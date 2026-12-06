package sbom

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubGenerator struct {
	hostCalls  atomic.Int32
	imageCalls atomic.Int32
	fn         func(ctx context.Context, imageRef string) (Result, error)
}

func (s *stubGenerator) GenerateHostSBOM(_ context.Context, rootPath string) (Result, error) {
	s.hostCalls.Add(1)
	return Result{
		Document: []byte(rootPath),
		SHA256:   "host-sha",
		Filename: "host.cdx.json",
		Format:   FormatCycloneDXJSON,
	}, nil
}

func (s *stubGenerator) GenerateImageSBOM(ctx context.Context, imageRef string) (Result, error) {
	s.imageCalls.Add(1)
	if s.fn != nil {
		return s.fn(ctx, imageRef)
	}
	return Result{
		Document: []byte(imageRef),
		SHA256:   "sha-" + imageRef,
		Filename: imageRef + ".cdx.json",
		Format:   FormatCycloneDXJSON,
	}, nil
}

func TestCachedGeneratorHitsEvictionAndErrors(t *testing.T) {
	t.Parallel()

	var failNext atomic.Bool
	failNext.Store(true)

	stub := &stubGenerator{
		fn: func(_ context.Context, imageRef string) (Result, error) {
			if imageRef == "flaky" && failNext.Swap(false) {
				return Result{}, errors.New("temporary scan failure")
			}
			return Result{
				Document: []byte("doc-" + imageRef),
				SHA256:   "sha-" + imageRef,
				Filename: imageRef + ".cdx.json",
				Format:   FormatCycloneDXJSON,
			}, nil
		},
	}

	cached, err := NewCachedGenerator(stub, 2)
	if err != nil {
		t.Fatalf("NewCachedGenerator() error = %v", err)
	}

	// Host scans always bypass cache.
	if _, err := cached.GenerateHostSBOM(context.Background(), "/host"); err != nil {
		t.Fatalf("GenerateHostSBOM() #1 error = %v", err)
	}
	if _, err := cached.GenerateHostSBOM(context.Background(), "/host"); err != nil {
		t.Fatalf("GenerateHostSBOM() #2 error = %v", err)
	}
	if stub.hostCalls.Load() != 2 {
		t.Errorf("hostCalls = %d, want 2", stub.hostCalls.Load())
	}

	// Errors are not cached.
	if _, err := cached.GenerateImageSBOM(context.Background(), "flaky"); err == nil {
		t.Fatalf("expected error on first flaky call")
	}
	resFlaky, err := cached.GenerateImageSBOM(context.Background(), "flaky")
	if err != nil {
		t.Fatalf("expected retry after error to succeed, got %v", err)
	}

	// Mutating returned Document must not corrupt cached entry.
	resFlaky.Document[0] = 'X'
	resFlaky2, err := cached.GenerateImageSBOM(context.Background(), "flaky")
	if err != nil {
		t.Fatalf("cached GenerateImageSBOM(flaky) error = %v", err)
	}
	if !bytes.Equal(resFlaky2.Document, []byte("doc-flaky")) {
		t.Errorf("cached Document mutated: %q", resFlaky2.Document)
	}

	// LRU eviction: capacity=2; insert img-a and img-b, evicting flaky.
	if _, err := cached.GenerateImageSBOM(context.Background(), "img-a"); err != nil {
		t.Fatalf("GenerateImageSBOM(img-a) error = %v", err)
	}
	if _, err := cached.GenerateImageSBOM(context.Background(), "img-b"); err != nil {
		t.Fatalf("GenerateImageSBOM(img-b) error = %v", err)
	}
	// Touch img-a so img-b becomes least recently used.
	if _, err := cached.GenerateImageSBOM(context.Background(), "img-a"); err != nil {
		t.Fatalf("GenerateImageSBOM(img-a) cache hit error = %v", err)
	}
	// Insert img-c -> evicts img-b, keeps img-a.
	if _, err := cached.GenerateImageSBOM(context.Background(), "img-c"); err != nil {
		t.Fatalf("GenerateImageSBOM(img-c) error = %v", err)
	}

	callsBefore := stub.imageCalls.Load()
	if _, err := cached.GenerateImageSBOM(context.Background(), "img-a"); err != nil {
		t.Fatalf("GenerateImageSBOM(img-a) after eviction error = %v", err)
	}
	if stub.imageCalls.Load() != callsBefore {
		t.Errorf("expected img-a to remain cached")
	}
	if _, err := cached.GenerateImageSBOM(context.Background(), "img-b"); err != nil {
		t.Fatalf("GenerateImageSBOM(img-b) after eviction error = %v", err)
	}
	if stub.imageCalls.Load() != callsBefore+1 {
		t.Errorf("expected img-b to have been evicted and rescanned")
	}
}

func TestCachedGeneratorSingleFlightConcurrency(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	stub := &stubGenerator{
		fn: func(_ context.Context, imageRef string) (Result, error) {
			if imageRef == "shared-image" {
				select {
				case <-started:
				default:
					close(started)
				}
				<-release
			}
			return Result{
				Document: []byte(fmt.Sprintf("sbom-%s", imageRef)),
				SHA256:   "digest-" + imageRef,
				Filename: imageRef + ".cdx.json",
				Format:   FormatCycloneDXJSON,
			}, nil
		},
	}

	cached, err := NewCachedGenerator(stub, 16)
	if err != nil {
		t.Fatalf("NewCachedGenerator() error = %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Go(func() {
			res, callErr := cached.GenerateImageSBOM(context.Background(), "shared-image")
			if callErr != nil {
				errs <- callErr
				return
			}
			if string(res.Document) != "sbom-shared-image" {
				errs <- fmt.Errorf("unexpected document %q", res.Document)
				return
			}
			errs <- nil
		})
	}

	<-started

	// A distinct image must complete without waiting on shared-image.
	otherDone := make(chan error, 1)
	go func() {
		_, otherErr := cached.GenerateImageSBOM(context.Background(), "other-image")
		otherDone <- otherErr
	}()
	select {
	case otherErr := <-otherDone:
		if otherErr != nil {
			t.Fatalf("other-image failed: %v", otherErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("distinct image scan was blocked by unrelated in-flight scan")
	}

	close(release)
	wg.Wait()
	close(errs)

	for callErr := range errs {
		if callErr != nil {
			t.Fatalf("worker failed: %v", callErr)
		}
	}
	if stub.imageCalls.Load() != 2 {
		t.Errorf("imageCalls = %d, want 2 (1 shared-image + 1 other-image)", stub.imageCalls.Load())
	}
}
