package sbom

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"strings"
	"sync"
)

const defaultCacheEntries = 256

type cacheEntry struct {
	key    string
	result Result
}

type inflightCall struct {
	done   chan struct{}
	result Result
	err    error
}

// CachedGenerator wraps a Generator with an in-memory LRU cache and single-flight deduplication for image SBOMs.
type CachedGenerator struct {
	inner      Generator
	maxEntries int

	mu       sync.Mutex
	lru      *list.List
	entries  map[string]*list.Element
	inFlight map[string]*inflightCall
}

// NewCachedGenerator creates a CachedGenerator around inner with the given maximum cached image entries.
func NewCachedGenerator(inner Generator, maxEntries int) (*CachedGenerator, error) {
	if inner == nil {
		return nil, errors.New("inner SBOM generator must not be nil")
	}
	if maxEntries <= 0 {
		maxEntries = defaultCacheEntries
	}
	return &CachedGenerator{
		inner:      inner,
		maxEntries: maxEntries,
		lru:        list.New(),
		entries:    make(map[string]*list.Element, maxEntries),
		inFlight:   make(map[string]*inflightCall),
	}, nil
}

// GenerateHostSBOM delegates directly to the underlying generator without caching.
func (c *CachedGenerator) GenerateHostSBOM(ctx context.Context, rootPath string) (Result, error) {
	return c.inner.GenerateHostSBOM(ctx, rootPath)
}

// GenerateImageSBOM returns a cached SBOM for imageRef or runs one deduplicated generation pass.
func (c *CachedGenerator) GenerateImageSBOM(ctx context.Context, imageRef string) (Result, error) {
	key := strings.TrimSpace(imageRef)

	c.mu.Lock()
	if elem, ok := c.entries[key]; ok {
		c.lru.MoveToFront(elem)
		res := cloneResult(elem.Value.(cacheEntry).result)
		c.mu.Unlock()
		return res, nil
	}

	if call, ok := c.inFlight[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return Result{}, call.err
			}
			return cloneResult(call.result), nil
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}

	call := &inflightCall{done: make(chan struct{})}
	c.inFlight[key] = call
	c.mu.Unlock()

	res, err := c.inner.GenerateImageSBOM(ctx, imageRef)

	c.mu.Lock()
	delete(c.inFlight, key)
	if err == nil && key != "" {
		c.putLocked(key, cloneResult(res))
	}
	call.result = res
	call.err = err
	close(call.done)
	c.mu.Unlock()

	if err != nil {
		return Result{}, err
	}
	return cloneResult(res), nil
}

func (c *CachedGenerator) putLocked(key string, res Result) {
	if elem, ok := c.entries[key]; ok {
		c.lru.MoveToFront(elem)
		elem.Value = cacheEntry{key: key, result: res}
		return
	}

	elem := c.lru.PushFront(cacheEntry{key: key, result: res})
	c.entries[key] = elem

	for c.lru.Len() > c.maxEntries {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		c.lru.Remove(oldest)
		delete(c.entries, oldest.Value.(cacheEntry).key)
	}
}

func cloneResult(res Result) Result {
	res.Document = bytes.Clone(res.Document)
	return res
}
