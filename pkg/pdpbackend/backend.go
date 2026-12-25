// Package pdpbackend defines Exposure's transport-agnostic Policy Decision Point
// backend interface, allowing both decoupled external sidecar/remote deployments
// and embedded in-process Grant pkg/pdp builds to share the same PEP runtime.
package pdpbackend

import (
	"context"
	"errors"
	"time"
)

// ErrUnsupported indicates that a backend does not implement a typed in-process
// fast-path operation and the caller should use the wire/sidecar path instead.
var ErrUnsupported = errors.New("pdp backend operation unsupported")

// ScopeSnapshot holds a compiled, slot-pinned set of authorized resource IDs
// returned by an in-process Grant PDP without wire serialization.
type ScopeSnapshot struct {
	Slot               uint64
	NextWindowBoundary time.Time
	ContainerAllowed   bool
	SortedIDs          []string
	IDSet              map[string]struct{}
	Contains           func(string) bool
}

// HasID reports whether resourceID is present in the snapshot using the zero-copy
// Contains predicate when available, falling back to IDSet.
func (s *ScopeSnapshot) HasID(resourceID string) bool {
	if s == nil {
		return false
	}
	if s.Contains != nil {
		return s.Contains(resourceID)
	}
	_, ok := s.IDSet[resourceID]
	return ok
}

// UserCheck represents a single user-mode authorization check passed directly
// to an in-process PDP without JSON marshaling overhead.
type UserCheck struct {
	Action       string
	ResourceType string
	ResourceID   string
}

// DirectBatchChecker is an optional fast-path interface implemented by
// in-process backends to evaluate user batch checks without JSON round-tripping.
type DirectBatchChecker interface {
	BatchCheckUserDirect(ctx context.Context, providerID string, checks []UserCheck, auth, org string) ([]bool, error)
}

// Backend abstracts Grant catalog retrieval, HTTP/gRPC capability decisions,
// user batch checks, and optional in-process scope/response fast paths.
type Backend interface {
	HTTPCatalog(ctx context.Context, providerID string) ([]byte, error)
	DecideHTTP(ctx context.Context, evidence []byte, auth, org string) (decisionJSON []byte, statusCode int, err error)
	GRPCCatalog(ctx context.Context, providerID string) ([]byte, error)
	DecideGRPC(ctx context.Context, evidence []byte, auth, org string) ([]byte, error)
	BatchCheckProviderUser(ctx context.Context, providerID string, checks []byte, auth, org string) ([]byte, error)

	// In-process fast-path hooks. External backends return ErrUnsupported.
	ResolveRecordScope(ctx context.Context, auth, org, providerID, capabilityID string, capabilityVersion uint64) (*ScopeSnapshot, error)
	IsFresh() bool

	Close() error
}
