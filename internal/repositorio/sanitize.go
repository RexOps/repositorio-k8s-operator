package repositorio

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

const hashSuffixBytes = 8 // 16 hex characters

// SanitizeName strips control characters, trims whitespace, and enforces MaxNameLength
// with a deterministic SHA-256 suffix when truncation is required.
func SanitizeName(name string) string {
	return truncateWithHash(cleanLabel(name), MaxNameLength)
}

// SanitizeExternalID strips control characters, trims whitespace, and enforces MaxExternalIDLength
// with a deterministic SHA-256 suffix when truncation is required.
func SanitizeExternalID(id string) string {
	return truncateWithHash(cleanLabel(id), MaxExternalIDLength)
}

// ClusterExternalID returns the deterministic external identifier for a cluster group node.
func ClusterExternalID(clusterName string) string {
	cleaned := SanitizeName(clusterName)
	if cleaned == "" {
		return ""
	}
	return SanitizeExternalID("k8s:" + cleaned + ":group")
}

// NodeExternalID returns the deterministic external identifier for a compute node system.
func NodeExternalID(clusterName, nodeName string) string {
	c := SanitizeName(clusterName)
	n := SanitizeName(nodeName)
	if c == "" || n == "" {
		return ""
	}
	return SanitizeExternalID("k8s:" + c + ":node:" + n)
}

// ServiceWorkloadPrefix returns the deterministic external ID prefix shared by replicas of one workload container.
func ServiceWorkloadPrefix(clusterName, workloadKey, containerName string) string {
	c := SanitizeName(clusterName)
	w := cleanLabel(workloadKey)
	cn := cleanLabel(containerName)
	if c == "" || w == "" || cn == "" {
		return ""
	}
	// Reserve 16 runes for the "#<slot>" replica suffix inside MaxExternalIDLength.
	return truncateWithHash("k8s:"+c+":wl:"+w+":"+cn, MaxExternalIDLength-16)
}

// ServiceSlotExternalID formats a concrete replica slot external identifier from a workload prefix.
func ServiceSlotExternalID(prefix string, slot int) string {
	cleaned := cleanLabel(prefix)
	if cleaned == "" {
		return ""
	}
	return SanitizeExternalID(fmt.Sprintf("%s#%d", cleaned, slot))
}

// SanitizeEnvironment strips control characters, trims whitespace, and enforces MaxEnvironmentLength.
func SanitizeEnvironment(env string) string {
	cleaned := cleanLabel(env)
	if utf8.RuneCountInString(cleaned) <= MaxEnvironmentLength {
		return cleaned
	}
	return takeRunes(cleaned, MaxEnvironmentLength)
}

// SanitizeFilename strips control characters, trims whitespace, and enforces MaxFilenameLength
// while preserving the filename suffix/extension when possible.
func SanitizeFilename(name string) string {
	cleaned := cleanLabel(name)
	if cleaned == "" || utf8.RuneCountInString(cleaned) <= MaxFilenameLength {
		return cleaned
	}

	ext := path.Ext(cleaned)
	extRunes := utf8.RuneCountInString(ext)
	// Preserve short extensions (for example ".cdx.json" or ".json") if there is room for prefix + hash.
	if ext != "" && ext != cleaned && extRunes <= 32 {
		sum := sha256.Sum256([]byte(cleaned))
		hashPart := hex.EncodeToString(sum[:hashSuffixBytes])
		prefixBudget := MaxFilenameLength - 1 - len(hashPart) - extRunes
		if prefixBudget > 0 {
			base := strings.TrimSuffix(cleaned, ext)
			return takeRunes(base, prefixBudget) + "-" + hashPart + ext
		}
	}

	return truncateWithHash(cleaned, MaxFilenameLength)
}

// ValidNodeID validates a positive base-10 int64 string matching Repositorio's _id check.
func ValidNodeID(id string) bool {
	if len(id) == 0 || len(id) > 19 || id[0] < '1' || id[0] > '9' {
		return false
	}
	for i := 1; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseInt(id, 10, 64)
	return err == nil
}

func cleanLabel(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func truncateWithHash(cleaned string, maxRunes int) string {
	if cleaned == "" || utf8.RuneCountInString(cleaned) <= maxRunes {
		return cleaned
	}
	sum := sha256.Sum256([]byte(cleaned))
	hashPart := hex.EncodeToString(sum[:hashSuffixBytes])
	prefixRunes := maxRunes - 1 - len(hashPart)
	if prefixRunes <= 0 {
		return takeRunes(hashPart, maxRunes)
	}
	return takeRunes(cleaned, prefixRunes) + "-" + hashPart
}

func takeRunes(s string, count int) string {
	if count <= 0 {
		return ""
	}
	n := 0
	for i := range s {
		if n == count {
			return s[:i]
		}
		n++
	}
	return s
}
