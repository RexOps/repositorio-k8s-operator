// Package repositorio defines domain types, HTTP client, and reconciliation logic for the Repositorio Service Tree API.
package repositorio

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// NodeKind identifies a node type in Repositorio's Service Tree hierarchy.
type NodeKind string

const (
	// NodeKindGroup represents a top-level grouping such as a Kubernetes cluster.
	NodeKindGroup NodeKind = "group"
	// NodeKindSystem represents a host or compute node inside a group.
	NodeKindSystem NodeKind = "system"
	// NodeKindService represents a workload, pod, or container service.
	NodeKindService NodeKind = "service"
	// NodeKindProject represents a software project attached to a group.
	NodeKindProject NodeKind = "project"

	// MaxNameLength is the maximum allowed length for Service Tree node names.
	MaxNameLength = 120
	// MaxEnvironmentLength is the maximum allowed length for system environment labels.
	MaxEnvironmentLength = 60
	// MaxFilenameLength is the maximum allowed length for uploaded SBOM filenames.
	MaxFilenameLength = 255
	// MaxExternalIDLength is the maximum allowed length for external node identifiers.
	MaxExternalIDLength = 255
	// MaxSBOMBytes is the maximum SBOM upload payload size accepted by Repositorio (10 MiB).
	MaxSBOMBytes = 10 * 1024 * 1024
)

var (
	// ErrUnauthorized indicates authentication failed or the session token was rejected.
	ErrUnauthorized = errors.New("repositorio unauthorized")
	// ErrNotFound indicates the requested Service Tree node or import does not exist.
	ErrNotFound = errors.New("repositorio resource not found")
	// ErrConflict indicates a duplicate name or state conflict in Repositorio.
	ErrConflict = errors.New("repositorio conflict")
	// ErrPayloadTooLarge indicates an SBOM document exceeds Repositorio's upload limit.
	ErrPayloadTooLarge = errors.New("repositorio payload too large")
)

// APIError describes a non-2xx HTTP response returned by the Repositorio API.
type APIError struct {
	Method     string
	Path       string
	StatusCode int
	Message    string
}

// Error formats the HTTP method, path, status code, and server message.
func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s %s failed (HTTP %d): %s", e.Method, e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("%s %s failed (HTTP %d)", e.Method, e.Path, e.StatusCode)
}

// Unwrap maps well-known HTTP status codes to sentinel errors.
func (e *APIError) Unwrap() error {
	switch e.StatusCode {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusConflict:
		return ErrConflict
	case http.StatusRequestEntityTooLarge:
		return ErrPayloadTooLarge
	default:
		return nil
	}
}

// Node mirrors a Service Tree entry returned by /_repositorio/admin/infrastructure.
type Node struct {
	ID          string   `json:"id,omitempty"`
	Kind        NodeKind `json:"kind"`
	ParentID    *string  `json:"parentId"`
	Name        string   `json:"name"`
	Environment *string  `json:"environment,omitempty"`
	ExternalID  *string  `json:"externalId,omitempty"`
	PositionX   *int     `json:"positionX,omitempty"`
	PositionY   *int     `json:"positionY,omitempty"`
}

// Link represents a runtime connection between two nodes in Repositorio's Service Tree.
type Link struct {
	ID           string `json:"id"`
	SourceID     string `json:"sourceId"`
	TargetID     string `json:"targetId"`
	Relationship string `json:"relationship"`
	Impact       string `json:"impact"`
}

// ImportSummary represents the metadata of an SBOM import record in Repositorio.
type ImportSummary struct {
	ID           string  `json:"id"`
	NodeID       string  `json:"nodeId"`
	Filename     string  `json:"filename"`
	Format       string  `json:"format"`
	Digest       string  `json:"digest"`
	Artifact     string  `json:"artifact"`
	PackageCount int     `json:"packageCount"`
	FileCount    int     `json:"fileCount"`
	State        string  `json:"state"`
	Message      *string `json:"message,omitempty"`
	CreatedAt    string  `json:"createdAt"`
	FinishedAt   *string `json:"finishedAt,omitempty"`
}

// Overview contains the Service Tree nodes, links, and latest SBOM import status per node.
type Overview struct {
	Nodes    []Node          `json:"nodes"`
	Links    []Link          `json:"links"`
	Latest   []ImportSummary `json:"latest"`
	Username string          `json:"username,omitempty"`
}

// Client interacts with the Repositorio admin infrastructure HTTP API.
type Client interface {
	Overview(ctx context.Context) (Overview, error)
	SaveNode(ctx context.Context, node Node) (Node, error)
	DeleteNode(ctx context.Context, nodeID string, cascade bool) error
	UploadSBOM(ctx context.Context, targetNodeID, filename string, document []byte) (string, error)
	RescanImport(ctx context.Context, importID string) (string, error)
}
