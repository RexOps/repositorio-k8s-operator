package health

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"
)

func TestHealthServerProbesAndShutdown(t *testing.T) {
	t.Parallel()

	srv := New("127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	stop, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer stop()

	baseURL := "http://" + srv.Addr()
	client := http.DefaultClient

	checkStatus := func(path string, wantCode int, wantBody string) {
		t.Helper()
		resp, reqErr := client.Get(baseURL + path)
		if reqErr != nil {
			t.Fatalf("GET %s error = %v", path, reqErr)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != wantCode || string(body) != wantBody {
			t.Errorf("GET %s = (%d, %q), want (%d, %q)", path, resp.StatusCode, body, wantCode, wantBody)
		}
	}

	checkStatus("/healthz", http.StatusOK, `{"status":"ok"}`)
	checkStatus("/readyz", http.StatusServiceUnavailable, `{"status":"not ready"}`)

	srv.SetReady(true)
	checkStatus("/readyz", http.StatusOK, `{"status":"ready"}`)

	srv.SetReady(false)
	checkStatus("/readyz", http.StatusServiceUnavailable, `{"status":"not ready"}`)

	stop()
	stop() // Idempotent second stop must not panic.
}
