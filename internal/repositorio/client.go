// Package repositorio defines domain types and client interfaces for the Repositorio Service Tree API.
package repositorio

import "context"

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
	// MaxSBOMBytes is the maximum SBOM upload payload size accepted by Repositorio (10 MiB).
	MaxSBOMBytes = 10 * 1024 * 1024
)

// Node mirrors a Service Tree entry returned by /_repositorio/admin/infrastructure.
type Node struct {
	ID          string   `json:"id,omitempty"`
	Kind        NodeKind `json:"kind"`
	ParentID    *string  `json:"parentId"`
	Name        string   `json:"name"`
	Environment *string  `json:"environment,omitempty"`
}

// ImportSummary represents the metadata of an SBOM import record in Repositorio.
type ImportSummary struct {
	ID       string `json:"id"`
	NodeID   string `json:"nodeId"`
	Filename string `json:"filename"`
	Format   string `json:"format"`
	Digest   string `json:"digest"`
	State    string `json:"state"`
}

// Overview contains the Service Tree nodes and latest SBOM import status per node.
type Overview struct {
	Nodes  []Node          `json:"nodes"`
	Latest []ImportSummary `json:"latest"`
}

// Client interacts with the Repositorio admin infrastructure HTTP API.
type Client interface {
	Overview(ctx context.Context) (Overview, error)
	SaveNode(ctx context.Context, node Node) (Node, error)
	UploadSBOM(ctx context.Context, targetNodeID, filename string, document []byte) (string, error)
}
