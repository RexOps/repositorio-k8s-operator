package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantStdout string
		wantErr    bool
	}{
		{
			name:       "version command",
			args:       []string{"version"},
			wantStdout: "repositorio-k8s dev\n",
		},
		{
			name:       "help flag",
			args:       []string{"--help"},
			wantStdout: "Usage: repositorio-k8s <controller|agent|version>\n",
		},
		{
			name:    "missing subcommand",
			args:    nil,
			wantErr: true,
		},
		{
			name:    "unknown subcommand",
			args:    []string{"invalid"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := run(context.Background(), tc.args, &stdout, &stderr)
			if (err != nil) != tc.wantErr {
				t.Fatalf("run(%v) error = %v, wantErr = %v", tc.args, err, tc.wantErr)
			}
			if tc.wantStdout != "" && stdout.String() != tc.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tc.wantStdout)
			}
			if tc.wantErr && !strings.Contains(stderr.String(), "Usage:") {
				t.Errorf("expected usage on stderr, got %q", stderr.String())
			}
		})
	}
}
