package repositorio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	adminBasePath        = "/_repositorio/admin"
	defaultHTTPTimeout   = 60 * time.Second
	defaultIdleTimeout   = 15 * time.Second
	defaultRefreshMargin = 60 * time.Second
	defaultSessionTTL    = 8 * time.Hour
	maxResponseBytes     = 32 * 1024 * 1024
	maxTokenFileBytes    = 16 * 1024
)

// HTTPClientOptions configures an HTTPClient for the Repositorio admin API.
type HTTPClientOptions struct {
	BaseURL       string
	Username      string
	Password      string
	APIToken      string
	TokenFile     string
	SessionToken  string
	HTTPClient    *http.Client
	RefreshMargin time.Duration
	Now           func() time.Time
}

// HTTPClient implements Client over Repositorio's HTTP admin API with automatic session handling.
type HTTPClient struct {
	adminURL       string
	username       string
	password       string
	hasCredentials bool
	tokenFile      string
	httpClient     *http.Client
	refreshMargin  time.Duration
	now            func() time.Time

	mu           sync.Mutex
	token        string
	tokenModTime time.Time
	tokenSize    int64
	expiresAt    time.Time
	ownSession   bool
}

// NewHTTPClient validates options and constructs an HTTPClient.
func NewHTTPClient(opts HTTPClientOptions) (*HTTPClient, error) {
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {
		return nil, errors.New("repositorio base URL must not be empty")
	}
	parsed, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("parse repositorio base URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("repositorio base URL scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("repositorio base URL host must not be empty")
	}

	username := strings.TrimSpace(opts.Username)
	hasCredentials := username != "" && opts.Password != ""
	tokenFile := strings.TrimSpace(opts.TokenFile)
	staticToken := strings.TrimSpace(opts.APIToken)
	if staticToken == "" {
		staticToken = strings.TrimSpace(opts.SessionToken)
	}

	if tokenFile == "" && staticToken == "" && !hasCredentials {
		return nil, errors.New("repositorio credentials or bearer token are required")
	}

	var (
		initialToken string
		tokenModTime time.Time
		tokenSize    int64
	)
	if tokenFile != "" {
		tok, modTime, size, readErr := readTokenFile(tokenFile)
		if readErr != nil {
			return nil, fmt.Errorf("read repositorio token file %q: %w", tokenFile, readErr)
		}
		initialToken = tok
		tokenModTime = modTime
		tokenSize = size
	} else if staticToken != "" {
		if !isValidBearerToken(staticToken) {
			return nil, errors.New("invalid repositorio bearer token format")
		}
		initialToken = staticToken
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = defaultHTTPClient()
	}

	margin := opts.RefreshMargin
	if margin <= 0 {
		margin = defaultRefreshMargin
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &HTTPClient{
		adminURL:       base + adminBasePath,
		username:       username,
		password:       opts.Password,
		hasCredentials: tokenFile == "" && staticToken == "" && hasCredentials,
		tokenFile:      tokenFile,
		httpClient:     httpClient,
		refreshMargin:  margin,
		now:            nowFn,
		token:          initialToken,
		tokenModTime:   tokenModTime,
		tokenSize:      tokenSize,
	}, nil
}

// Close revokes the active session if it was created by this client.
func (c *HTTPClient) Close(ctx context.Context) error {
	c.mu.Lock()
	if !c.ownSession || c.token == "" {
		c.mu.Unlock()
		return nil
	}
	token := c.token
	c.token = ""
	c.ownSession = false
	c.expiresAt = time.Time{}
	c.mu.Unlock()

	status, body, err := c.doRaw(ctx, http.MethodDelete, "/session", nil, "", nil, token)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent && status != http.StatusOK && status != http.StatusUnauthorized {
		return newAPIError(http.MethodDelete, "/session", status, body)
	}
	return nil
}

// Overview fetches the full Service Tree and latest SBOM import statuses.
func (c *HTTPClient) Overview(ctx context.Context) (Overview, error) {
	status, body, err := c.doAuthorized(ctx, http.MethodGet, "/infrastructure", nil, "", nil)
	if err != nil {
		return Overview{}, err
	}
	if status != http.StatusOK {
		return Overview{}, newAPIError(http.MethodGet, "/infrastructure", status, body)
	}
	var result Overview
	if err := json.Unmarshal(body, &result); err != nil {
		return Overview{}, fmt.Errorf("decode infrastructure overview: %w", err)
	}
	return result, nil
}

type saveNodePayload struct {
	Kind        NodeKind `json:"kind"`
	ParentID    *string  `json:"parentId"`
	Name        string   `json:"name"`
	Environment *string  `json:"environment,omitempty"`
	ExternalID  *string  `json:"externalId,omitempty"`
}

// SaveNode creates a new Service Tree node when node.ID is empty or updates an existing node otherwise.
func (c *HTTPClient) SaveNode(ctx context.Context, node Node) (Node, error) {
	if node.Kind == "" {
		return Node{}, errors.New("node kind must not be empty")
	}
	if strings.TrimSpace(node.Name) == "" {
		return Node{}, errors.New("node name must not be empty")
	}

	method := http.MethodPost
	endpoint := "/infrastructure/nodes"
	expectedStatus := http.StatusCreated
	if node.ID != "" {
		if !ValidNodeID(node.ID) {
			return Node{}, fmt.Errorf("invalid node ID %q", node.ID)
		}
		method = http.MethodPut
		endpoint = "/infrastructure/nodes/" + node.ID
		expectedStatus = http.StatusOK
	}

	payload := saveNodePayload{
		Kind:       node.Kind,
		ParentID:   node.ParentID,
		Name:       node.Name,
		ExternalID: node.ExternalID,
	}
	if node.Kind == NodeKindSystem {
		payload.Environment = node.Environment
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return Node{}, fmt.Errorf("encode node payload: %w", err)
	}

	status, body, err := c.doAuthorized(ctx, method, endpoint, nil, "application/json", encoded)
	if err != nil {
		return Node{}, err
	}
	if status != expectedStatus {
		return Node{}, newAPIError(method, endpoint, status, body)
	}

	var saved Node
	if err := json.Unmarshal(body, &saved); err != nil {
		return Node{}, fmt.Errorf("decode saved node: %w", err)
	}
	return saved, nil
}

// DeleteNode removes an existing Service Tree node by ID, optionally cascading to descendants.
func (c *HTTPClient) DeleteNode(ctx context.Context, nodeID string, cascade bool) error {
	if !ValidNodeID(nodeID) {
		return fmt.Errorf("invalid node ID %q", nodeID)
	}

	endpoint := "/infrastructure/nodes/" + nodeID
	var query url.Values
	if cascade {
		query = url.Values{"cascade": {"1"}}
	}

	status, body, err := c.doAuthorized(ctx, http.MethodDelete, endpoint, query, "", nil)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return newAPIError(http.MethodDelete, endpoint, status, body)
	}
	return nil
}

type importIDResponse struct {
	ID string `json:"id"`
}

// UploadSBOM uploads a CycloneDX or SPDX SBOM document to a target Service Tree node and returns the queued import ID.
func (c *HTTPClient) UploadSBOM(ctx context.Context, targetNodeID, filename string, document []byte) (string, error) {
	if !ValidNodeID(targetNodeID) {
		return "", fmt.Errorf("invalid target node ID %q", targetNodeID)
	}
	cleanedName := cleanLabel(filename)
	if cleanedName == "" || utf8.RuneCountInString(cleanedName) > MaxFilenameLength {
		return "", fmt.Errorf("invalid SBOM filename %q", filename)
	}
	if len(document) == 0 {
		return "", errors.New("SBOM document must not be empty")
	}
	if len(document) > MaxSBOMBytes {
		return "", fmt.Errorf("%w: SBOM size %d exceeds %d bytes", ErrPayloadTooLarge, len(document), MaxSBOMBytes)
	}

	query := url.Values{
		"target":   {targetNodeID},
		"filename": {cleanedName},
	}

	status, body, err := c.doAuthorized(ctx, http.MethodPost, "/infrastructure/imports", query, "application/octet-stream", document)
	if err != nil {
		return "", err
	}
	if status != http.StatusAccepted {
		return "", newAPIError(http.MethodPost, "/infrastructure/imports", status, body)
	}

	var resp importIDResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("decode import response: %w", err)
	}
	if resp.ID == "" {
		return "", errors.New("repositorio returned empty import ID")
	}
	return resp.ID, nil
}

// RescanImport triggers a new Trivy vulnerability scan for an existing SBOM import.
func (c *HTTPClient) RescanImport(ctx context.Context, importID string) (string, error) {
	if !ValidNodeID(importID) {
		return "", fmt.Errorf("invalid import ID %q", importID)
	}

	endpoint := "/infrastructure/imports/" + importID + "/rescan"
	status, body, err := c.doAuthorized(ctx, http.MethodPost, endpoint, nil, "", nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusAccepted {
		return "", newAPIError(http.MethodPost, endpoint, status, body)
	}

	var resp importIDResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("decode rescan response: %w", err)
	}
	if resp.ID == "" {
		return "", errors.New("repositorio returned empty import ID on rescan")
	}
	return resp.ID, nil
}

func (c *HTTPClient) ensureToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.tokenFile != "" {
		return c.tokenFromFileLocked(false)
	}

	if !c.hasCredentials {
		if c.token == "" {
			return "", ErrUnauthorized
		}
		return c.token, nil
	}

	if c.tokenValidLocked() {
		return c.token, nil
	}

	return c.loginLocked(ctx)
}

func (c *HTTPClient) tokenFromFileLocked(force bool) (string, error) {
	info, err := os.Stat(c.tokenFile)
	if err != nil {
		if c.token != "" && !force {
			return c.token, nil
		}
		return "", fmt.Errorf("stat repositorio token file %q: %w", c.tokenFile, err)
	}
	if !force && c.token != "" && info.Size() == c.tokenSize && info.ModTime().Equal(c.tokenModTime) {
		return c.token, nil
	}

	tok, modTime, size, err := readTokenFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("read repositorio token file %q: %w", c.tokenFile, err)
	}
	c.token = tok
	c.tokenModTime = modTime
	c.tokenSize = size
	return c.token, nil
}

func (c *HTTPClient) refreshTokenFile(failedToken string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	tok, err := c.tokenFromFileLocked(true)
	if err != nil {
		return "", err
	}
	if tok == failedToken {
		return "", ErrUnauthorized
	}
	return tok, nil
}

func (c *HTTPClient) refreshToken(ctx context.Context, failedToken string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.hasCredentials {
		return "", ErrUnauthorized
	}

	// Another concurrent caller may already have refreshed the session after the 401.
	if c.token != "" && c.token != failedToken && c.tokenValidLocked() {
		return c.token, nil
	}

	return c.loginLocked(ctx)
}

func (c *HTTPClient) tokenValidLocked() bool {
	if c.token == "" {
		return false
	}
	if c.expiresAt.IsZero() {
		return true
	}
	return c.now().Before(c.expiresAt.Add(-c.refreshMargin))
}

func (c *HTTPClient) loginLocked(ctx context.Context) (string, error) {
	payload, err := json.Marshal(struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{
		Username: c.username,
		Password: c.password,
	})
	if err != nil {
		return "", fmt.Errorf("encode login payload: %w", err)
	}

	status, body, err := c.doRaw(ctx, http.MethodPost, "/session", nil, "application/json", payload, "")
	if err != nil {
		return "", err
	}
	if status != http.StatusCreated {
		return "", newAPIError(http.MethodPost, "/session", status, body)
	}

	var resp struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expiresIn"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("decode session response: %w", err)
	}
	if !isValidSessionToken(resp.Token) {
		return "", errors.New("repositorio returned invalid session token")
	}

	ttl := defaultSessionTTL
	if resp.ExpiresIn > 0 {
		ttl = time.Duration(resp.ExpiresIn) * time.Second
	}

	c.token = resp.Token
	c.expiresAt = c.now().Add(ttl)
	c.ownSession = true
	return c.token, nil
}

func (c *HTTPClient) doAuthorized(ctx context.Context, method, endpoint string, query url.Values, contentType string, body []byte) (int, []byte, error) {
	token, err := c.ensureToken(ctx)
	if err != nil {
		return 0, nil, err
	}

	status, respBody, err := c.doRaw(ctx, method, endpoint, query, contentType, body, token)
	if err != nil {
		return 0, nil, err
	}

	if status == http.StatusUnauthorized {
		if c.tokenFile != "" {
			if newToken, reloadErr := c.refreshTokenFile(token); reloadErr == nil && newToken != "" {
				return c.doRaw(ctx, method, endpoint, query, contentType, body, newToken)
			}
			return status, respBody, nil
		}
		if c.hasCredentials {
			newToken, refreshErr := c.refreshToken(ctx, token)
			if refreshErr != nil {
				return 0, nil, refreshErr
			}
			return c.doRaw(ctx, method, endpoint, query, contentType, body, newToken)
		}
	}

	return status, respBody, nil
}

func (c *HTTPClient) doRaw(ctx context.Context, method, endpoint string, query url.Values, contentType string, body []byte, token string) (int, []byte, error) {
	targetURL := c.adminURL + endpoint
	if len(query) > 0 {
		targetURL += "?" + query.Encode()
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("create request %s %s: %w", method, endpoint, err)
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("read response %s %s: %w", method, endpoint, err)
	}

	return resp.StatusCode, respBody, nil
}

func newAPIError(method, endpoint string, status int, body []byte) error {
	var parsed struct {
		Error string `json:"error"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &parsed)
	}
	return &APIError{
		Method:     method,
		Path:       endpoint,
		StatusCode: status,
		Message:    strings.TrimSpace(parsed.Error),
	}
}

func isValidBearerToken(token string) bool {
	return isValidSessionToken(token) || isValidJWT(token)
}

func isValidJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 || !isBase64URL(part) {
			return false
		}
	}
	return true
}

func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		isAlpha := (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
		isDigit := ch >= '0' && ch <= '9'
		if !isAlpha && !isDigit && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

func readTokenFile(path string) (string, time.Time, int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", time.Time{}, 0, err
	}
	if info.IsDir() {
		return "", time.Time{}, 0, errors.New("token path is a directory")
	}
	if info.Size() > maxTokenFileBytes {
		return "", time.Time{}, 0, fmt.Errorf("token file exceeds %d bytes", maxTokenFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", time.Time{}, 0, err
	}
	token := strings.TrimSpace(string(data))
	if !isValidBearerToken(token) {
		return "", time.Time{}, 0, errors.New("token file does not contain a valid bearer token")
	}
	return token, info.ModTime(), info.Size(), nil
}

func defaultHTTPClient() *http.Client {
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := base.Clone()
		cloned.IdleConnTimeout = defaultIdleTimeout
		return &http.Client{
			Timeout:   defaultHTTPTimeout,
			Transport: cloned,
		}
	}
	return &http.Client{Timeout: defaultHTTPTimeout}
}

func isValidSessionToken(token string) bool {
	if len(token) != 64 {
		return false
	}
	for i := 0; i < len(token); i++ {
		ch := token[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return false
		}
	}
	return true
}
