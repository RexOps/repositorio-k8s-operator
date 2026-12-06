package repositorio

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeName(t *testing.T) {
	t.Run("strips control characters and trims whitespace", func(t *testing.T) {
		got := SanitizeName(" \t default/web-\x00api\x1f-\x7fpod \n ")
		want := "default/web-api-pod"
		if got != want {
			t.Errorf("SanitizeName() = %q, want %q", got, want)
		}
	})

	t.Run("preserves names up to MaxNameLength", func(t *testing.T) {
		exact := strings.Repeat("a", MaxNameLength)
		if got := SanitizeName(exact); got != exact {
			t.Errorf("len(SanitizeName(exact)) = %d, want %d", len(got), MaxNameLength)
		}
	})

	t.Run("truncates long names deterministically with sha256 suffix", func(t *testing.T) {
		long := "namespace/" + strings.Repeat("ä", 130)
		first := SanitizeName(long)
		second := SanitizeName(long)

		if first != second {
			t.Fatalf("SanitizeName() not deterministic: %q != %q", first, second)
		}
		if gotLen := utf8.RuneCountInString(first); gotLen != MaxNameLength {
			t.Fatalf("rune count = %d, want %d", gotLen, MaxNameLength)
		}
		if !utf8.ValidString(first) {
			t.Fatalf("SanitizeName() produced invalid UTF-8: %q", first)
		}
		if other := SanitizeName(long + "-2"); other == first {
			t.Errorf("expected distinct hashes for distinct long names")
		}
	})
}

func TestSanitizeEnvironment(t *testing.T) {
	got := SanitizeEnvironment(" \n prod-\x07eu-central ")
	if got != "prod-eu-central" {
		t.Errorf("SanitizeEnvironment() = %q, want %q", got, "prod-eu-central")
	}

	long := strings.Repeat("ü", MaxEnvironmentLength+15)
	truncated := SanitizeEnvironment(long)
	if utf8.RuneCountInString(truncated) != MaxEnvironmentLength {
		t.Errorf("rune count = %d, want %d", utf8.RuneCountInString(truncated), MaxEnvironmentLength)
	}
	if !utf8.ValidString(truncated) {
		t.Errorf("invalid UTF-8 after truncation")
	}
}

func TestSanitizeFilename(t *testing.T) {
	short := SanitizeFilename("  web-pod.cdx.json\n")
	if short != "web-pod.cdx.json" {
		t.Errorf("SanitizeFilename() = %q, want %q", short, "web-pod.cdx.json")
	}

	long := strings.Repeat("svc-", 80) + ".cdx.json"
	got := SanitizeFilename(long)
	if utf8.RuneCountInString(got) > MaxFilenameLength {
		t.Fatalf("filename rune count = %d, want <= %d", utf8.RuneCountInString(got), MaxFilenameLength)
	}
	if !strings.HasSuffix(got, ".json") {
		t.Errorf("expected extension preserved, got %q", got)
	}
}

func TestValidNodeID(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{id: "1", want: true},
		{id: "42", want: true},
		{id: "9223372036854775807", want: true},
		{id: "", want: false},
		{id: "0", want: false},
		{id: "01", want: false},
		{id: "-1", want: false},
		{id: "9223372036854775808", want: false},
		{id: "12345678901234567890", want: false},
		{id: "12a", want: false},
	}

	for _, tc := range tests {
		if got := ValidNodeID(tc.id); got != tc.want {
			t.Errorf("ValidNodeID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestExternalIDBuilders(t *testing.T) {
	if got := ClusterExternalID("k8s-prod"); got != "k8s:k8s-prod:group" {
		t.Errorf("ClusterExternalID() = %q", got)
	}
	if got := NodeExternalID("k8s-prod", "worker-01"); got != "k8s:k8s-prod:node:worker-01" {
		t.Errorf("NodeExternalID() = %q", got)
	}

	longPrefix := ServiceWorkloadPrefix(
		strings.Repeat("c", 60),
		"Deployment/ns/"+strings.Repeat("w", 220),
		"container",
	)
	slotID := ServiceSlotExternalID(longPrefix, 12)
	if utf8.RuneCountInString(slotID) > MaxExternalIDLength {
		t.Errorf("slot external ID exceeds MaxExternalIDLength: %d", utf8.RuneCountInString(slotID))
	}
	if !strings.HasSuffix(slotID, "#12") {
		t.Errorf("expected #12 suffix on %q", slotID)
	}
}
