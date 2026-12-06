package repositorio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testToken(hexChar byte) string {
	return strings.Repeat(string(hexChar), 64)
}

func testJWT(suffix string) string {
	return "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInNjb3BlIjoiaW5mcmFzdHJ1Y3R1cmUifQ.sig_" + suffix
}

func TestHTTPClientSessionLifecycleAndOverview(t *testing.T) {
	t.Parallel()

	token1 := testToken('a')
	var loginCalls atomic.Int32
	var logoutCalls atomic.Int32
	var gotAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/_repositorio/admin/session":
			loginCalls.Add(1)
			var creds map[string]string
			if err := json.NewDecoder(r.Body).Decode(&creds); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if creds["username"] != "admin" || creds["password"] != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":%q,"expiresIn":28800}`, token1)

		case r.Method == http.MethodGet && r.URL.Path == "/_repositorio/admin/infrastructure":
			gotAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"nodes":[{"id":"1","kind":"group","parentId":null,"name":"k8s-prod"}],"links":[],"latest":[]}`)

		case r.Method == http.MethodDelete && r.URL.Path == "/_repositorio/admin/session":
			if r.Header.Get("Authorization") == "Bearer "+token1 {
				logoutCalls.Add(1)
			}
			w.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewHTTPClient(HTTPClientOptions{
		BaseURL:  srv.URL,
		Username: "admin",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	overview, err := client.Overview(context.Background())
	if err != nil {
		t.Fatalf("Overview() error = %v", err)
	}
	if gotAuth != "Bearer "+token1 {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer "+token1)
	}
	if len(overview.Nodes) != 1 || overview.Nodes[0].Name != "k8s-prod" {
		t.Errorf("unexpected overview nodes: %+v", overview.Nodes)
	}
	if loginCalls.Load() != 1 {
		t.Errorf("loginCalls = %d, want 1", loginCalls.Load())
	}

	if err := client.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if logoutCalls.Load() != 1 {
		t.Errorf("logoutCalls = %d, want 1", logoutCalls.Load())
	}
}

func TestHTTPClientProactiveRefresh(t *testing.T) {
	t.Parallel()

	token1 := testToken('1')
	token2 := testToken('2')
	var loginSeq atomic.Int32
	var seenTokens []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_repositorio/admin/session":
			n := loginSeq.Add(1)
			tok := token1
			if n > 1 {
				tok = token2
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":%q,"expiresIn":300}`, tok)
		case "/_repositorio/admin/infrastructure":
			seenTokens = append(seenTokens, r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"nodes":[],"links":[],"latest":[]}`)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	client, err := NewHTTPClient(HTTPClientOptions{
		BaseURL:       srv.URL,
		Username:      "admin",
		Password:      "secret",
		RefreshMargin: 60 * time.Second,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	if _, err := client.Overview(context.Background()); err != nil {
		t.Fatalf("first Overview() error = %v", err)
	}
	now = now.Add(200 * time.Second)
	if _, err := client.Overview(context.Background()); err != nil {
		t.Fatalf("second Overview() error = %v", err)
	}
	now = now.Add(50 * time.Second) // 250s elapsed -> within 60s refresh margin of 300s TTL
	if _, err := client.Overview(context.Background()); err != nil {
		t.Fatalf("third Overview() error = %v", err)
	}

	if loginSeq.Load() != 2 {
		t.Fatalf("loginSeq = %d, want 2", loginSeq.Load())
	}
	if len(seenTokens) != 3 || seenTokens[0] != "Bearer "+token1 || seenTokens[1] != "Bearer "+token1 || seenTokens[2] != "Bearer "+token2 {
		t.Errorf("unexpected token progression: %v", seenTokens)
	}
}

func TestHTTPClientReauthOn401AndSingleFlightRefresh(t *testing.T) {
	t.Parallel()

	var loginCalls atomic.Int32
	var validToken atomic.Value
	validToken.Store("")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_repositorio/admin/session":
			n := loginCalls.Add(1)
			tok := fmt.Sprintf("%064x", n)
			validToken.Store(tok)
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":%q,"expiresIn":3600}`, tok)

		case "/_repositorio/admin/infrastructure/nodes":
			if r.Header.Get("Authorization") != "Bearer "+validToken.Load().(string) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"Authentication required"}`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"id":"10","kind":"group","parentId":null,"name":"cluster"}`)
			if len(body) == 0 {
				t.Errorf("expected non-empty request body after 401 retry")
			}

		case "/_repositorio/admin/infrastructure":
			if r.Header.Get("Authorization") != "Bearer "+validToken.Load().(string) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"Authentication required"}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"nodes":[],"links":[],"latest":[]}`)
		}
	}))
	defer srv.Close()

	client, err := NewHTTPClient(HTTPClientOptions{
		BaseURL:  srv.URL,
		Username: "admin",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	// Prime the initial session with token1.
	if _, err := client.Overview(context.Background()); err != nil {
		t.Fatalf("initial Overview() error = %v", err)
	}

	// Simulate server-side session expiry.
	validToken.Store(testToken('e'))

	// Verify SaveNode replays its JSON body after 401 re-authentication.
	saved, err := client.SaveNode(context.Background(), Node{Kind: NodeKindGroup, Name: "cluster"})
	if err != nil {
		t.Fatalf("SaveNode() after 401 error = %v", err)
	}
	if saved.ID != "10" {
		t.Errorf("saved.ID = %q, want 10", saved.ID)
	}
	if loginCalls.Load() != 2 {
		t.Fatalf("loginCalls = %d, want 2", loginCalls.Load())
	}

	// Now expire again and run concurrent Overview calls; only ONE extra login must occur.
	validToken.Store(testToken('d'))

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Go(func() {
			_, callErr := client.Overview(context.Background())
			errs <- callErr
		})
	}
	wg.Wait()
	close(errs)

	for callErr := range errs {
		if callErr != nil {
			t.Fatalf("concurrent Overview() error = %v", callErr)
		}
	}
	if loginCalls.Load() != 3 {
		t.Errorf("loginCalls after concurrent 401s = %d, want 3 (single re-login)", loginCalls.Load())
	}
}

func TestHTTPClientEndpointsAndErrors(t *testing.T) {
	t.Parallel()

	staticTok := testToken('f')
	var logoutCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+staticTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/_repositorio/admin/session":
			logoutCalled.Store(true)
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodPost && r.URL.Path == "/_repositorio/admin/infrastructure/nodes":
			var raw map[string]any
			if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if val, exists := raw["parentId"]; !exists || val != nil {
				t.Errorf("expected explicit parentId: null, got exists=%v val=%v", exists, val)
			}
			if raw["name"] == "duplicate" {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":"Dieser Name wird auf derselben Ebene bereits verwendet."}`)
				return
			}
			extID, _ := raw["externalId"].(string)
			w.WriteHeader(http.StatusCreated)
			if extID != "" {
				_, _ = fmt.Fprintf(w, `{"id":"5","kind":"group","parentId":null,"name":"k8s","externalId":%q}`, extID)
				return
			}
			_, _ = io.WriteString(w, `{"id":"5","kind":"group","parentId":null,"name":"k8s"}`)

		case r.Method == http.MethodPut && r.URL.Path == "/_repositorio/admin/infrastructure/nodes/99":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"Eintrag nicht gefunden."}`)

		case r.Method == http.MethodDelete && r.URL.Path == "/_repositorio/admin/infrastructure/nodes/5":
			if r.URL.Query().Get("cascade") == "1" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"Der Eintrag enthält noch untergeordnete Einträge."}`)

		case r.Method == http.MethodDelete && r.URL.Path == "/_repositorio/admin/infrastructure/nodes/12":
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodDelete && r.URL.Path == "/_repositorio/admin/infrastructure/nodes/99":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"Eintrag nicht gefunden."}`)

		case r.Method == http.MethodPost && r.URL.Path == "/_repositorio/admin/infrastructure/imports":
			if got := r.Header.Get("Content-Type"); got != "application/octet-stream" {
				t.Errorf("Content-Type = %q, want application/octet-stream", got)
			}
			if r.URL.Query().Get("target") != "5" || r.URL.Query().Get("filename") != "pod.cdx.json" {
				t.Errorf("unexpected query params: %s", r.URL.RawQuery)
			}
			payload, _ := io.ReadAll(r.Body)
			if string(payload) != `{"bomFormat":"CycloneDX"}` {
				t.Errorf("unexpected SBOM payload: %s", payload)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{"id":"77"}`)

		case r.Method == http.MethodPost && r.URL.Path == "/_repositorio/admin/infrastructure/imports/77/rescan":
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{"id":"77"}`)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewHTTPClient(HTTPClientOptions{
		BaseURL:      srv.URL,
		SessionToken: staticTok,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	extID := "k8s:k8s:group"
	created, err := client.SaveNode(context.Background(), Node{Kind: NodeKindGroup, Name: "k8s", ExternalID: &extID})
	if err != nil || created.ID != "5" || created.ExternalID == nil || *created.ExternalID != extID {
		t.Fatalf("SaveNode(create) = %+v, err = %v", created, err)
	}

	if err := client.DeleteNode(context.Background(), "12", false); err != nil {
		t.Fatalf("DeleteNode(leaf) error = %v", err)
	}
	if err := client.DeleteNode(context.Background(), "5", false); !errors.Is(err, ErrConflict) {
		t.Errorf("expected ErrConflict when deleting parent without cascade, got %v", err)
	}
	if err := client.DeleteNode(context.Background(), "5", true); err != nil {
		t.Fatalf("DeleteNode(cascade) error = %v", err)
	}
	if err := client.DeleteNode(context.Background(), "99", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
	if err := client.DeleteNode(context.Background(), "bad", false); err == nil {
		t.Errorf("expected error for invalid node ID in DeleteNode")
	}

	_, err = client.SaveNode(context.Background(), Node{Kind: NodeKindGroup, Name: "duplicate"})
	if !errors.Is(err, ErrConflict) {
		t.Errorf("expected ErrConflict, got %v", err)
	}

	_, err = client.SaveNode(context.Background(), Node{ID: "99", Kind: NodeKindGroup, Name: "missing"})
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}

	importID, err := client.UploadSBOM(context.Background(), "5", "pod.cdx.json", []byte(`{"bomFormat":"CycloneDX"}`))
	if err != nil || importID != "77" {
		t.Fatalf("UploadSBOM() = %q, err = %v", importID, err)
	}

	rescanID, err := client.RescanImport(context.Background(), "77")
	if err != nil || rescanID != "77" {
		t.Fatalf("RescanImport() = %q, err = %v", rescanID, err)
	}

	// Client-side validation checks.
	if _, err := client.UploadSBOM(context.Background(), "bad", "pod.cdx.json", []byte("{}")); err == nil {
		t.Errorf("expected error for invalid target node ID")
	}
	if _, err := client.UploadSBOM(context.Background(), "5", "pod.cdx.json", nil); err == nil {
		t.Errorf("expected error for empty SBOM payload")
	}
	oversized := make([]byte, MaxSBOMBytes+1)
	if _, err := client.UploadSBOM(context.Background(), "5", "pod.cdx.json", oversized); !errors.Is(err, ErrPayloadTooLarge) {
		t.Errorf("expected ErrPayloadTooLarge, got %v", err)
	}
	if _, err := client.RescanImport(context.Background(), "0"); err == nil {
		t.Errorf("expected error for invalid import ID")
	}

	// Static token mode must not revoke external token on Close.
	if err := client.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if logoutCalled.Load() {
		t.Errorf("static session token must not call DELETE /session on Close")
	}
}

func TestHTTPClientJWTAuthenticationAndValidation(t *testing.T) {
	t.Parallel()

	jwtTok := testJWT("v1")
	var sessionCalls atomic.Int32
	var gotAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_repositorio/admin/session":
			sessionCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		case r.Method == http.MethodGet && r.URL.Path == "/_repositorio/admin/infrastructure":
			gotAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"nodes":[{"id":"1","kind":"group","parentId":null,"name":"k8s"}],"links":[],"latest":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewHTTPClient(HTTPClientOptions{
		BaseURL:  srv.URL,
		APIToken: jwtTok,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient(APIToken) error = %v", err)
	}

	overview, err := client.Overview(context.Background())
	if err != nil {
		t.Fatalf("Overview() error = %v", err)
	}
	if gotAuth != "Bearer "+jwtTok {
		t.Errorf("Authorization = %q, want Bearer %s", gotAuth, jwtTok)
	}
	if len(overview.Nodes) != 1 || overview.Nodes[0].Name != "k8s" {
		t.Errorf("unexpected overview: %+v", overview)
	}
	if err := client.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if sessionCalls.Load() != 0 {
		t.Errorf("JWT mode must never call /session, got %d calls", sessionCalls.Load())
	}

	for _, invalid := range []string{"not-a-token", "a.b", "hdr.pay.", "hdr.pay.sig+invalid"} {
		if _, err := NewHTTPClient(HTTPClientOptions{BaseURL: srv.URL, APIToken: invalid}); err == nil {
			t.Errorf("expected invalid token %q to be rejected", invalid)
		}
	}
}

func TestHTTPClientTokenFileRotation(t *testing.T) {
	t.Parallel()

	jwt1 := testJWT("first")
	jwt2 := testJWT("rotated")
	var accepted atomic.Value
	accepted.Store(jwt1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_repositorio/admin/infrastructure" {
			want := "Bearer " + accepted.Load().(string)
			if r.Header.Get("Authorization") != want {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"Authentication required"}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"nodes":[],"links":[],"latest":[]}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte(jwt1+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(jwt1) error = %v", err)
	}

	client, err := NewHTTPClient(HTTPClientOptions{
		BaseURL:   srv.URL,
		TokenFile: tokenPath,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient(TokenFile) error = %v", err)
	}

	if _, err := client.Overview(context.Background()); err != nil {
		t.Fatalf("initial Overview() error = %v", err)
	}

	// Server switches to jwt2; client should hit 401 with jwt1, reload token file, and retry with jwt2.
	accepted.Store(jwt2)
	if err := os.WriteFile(tokenPath, []byte(jwt2+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(jwt2) error = %v", err)
	}
	if _, err := client.Overview(context.Background()); err != nil {
		t.Fatalf("Overview() after token rotation error = %v", err)
	}

	// Server revokes jwt2 without rotating the file -> must return ErrUnauthorized cleanly.
	accepted.Store(testJWT("other"))
	if _, err := client.Overview(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("expected ErrUnauthorized when rotated token still rejected, got %v", err)
	}
}
