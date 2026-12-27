package tenant

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

const (
	ActorTypeUser  = "user"
	ActorTypeCI    = "ci"
	ActorTypeAgent = "agent"

	ScopeQuarantineApprove = "quarantine:approve"
)

var (
	// ErrMissingTenantContext is returned when a DB or domain operation is invoked
	// without a validated tenant.Context attached to context.Context.
	ErrMissingTenantContext = errors.New("missing validated tenant context")

	// ErrAgentCannotApprove enforces Invariant #13: agent principals can never hold quarantine:approve.
	ErrAgentCannotApprove = errors.New("agent principals cannot hold quarantine:approve scope")
)

// Context holds the immutable, verified tenant and actor identity attached by auth middleware.
type Context struct {
	OrgID              uuid.UUID
	RepoID             *uuid.UUID
	QuarantineRecordID *uuid.UUID
	ActorID            string
	ActorType          string
	Role               string
	Scopes             []string
}

// HasScope reports whether the principal holds the requested scope.
func (c Context) HasScope(scope string) bool {
	for _, s := range c.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// IsAgent reports whether the principal is an automated agent.
func (c Context) IsAgent() bool {
	return c.ActorType == ActorTypeAgent
}

// AllowsRepo reports whether the principal is allowed to access repoID.
// Org-wide credentials (RepoID == nil) can access any repository in the org;
// repo-scoped credentials are restricted strictly to their bound repository.
func (c Context) AllowsRepo(repoID uuid.UUID) bool {
	if c.RepoID == nil {
		return true
	}
	return *c.RepoID == repoID
}

// IsRecordScoped reports whether the principal is restricted to a single quarantine record
// (e.g., a short-lived single-record agent token issued via an outbound agent webhook).
func (c Context) IsRecordScoped() bool {
	return c.QuarantineRecordID != nil
}

// AllowsQuarantineRecord reports whether the principal is allowed to access recordID.
// Principals without a record binding (QuarantineRecordID == nil) may access any record
// within their org/repo scope; single-record agent tokens are restricted strictly to
// their bound quarantine_record_id.
func (c Context) AllowsQuarantineRecord(recordID uuid.UUID) bool {
	if c.QuarantineRecordID == nil {
		return true
	}
	return *c.QuarantineRecordID == recordID
}

type contextKey struct{}

// WithContext returns a derived context carrying the validated tenant.Context.
func WithContext(ctx context.Context, tc Context) context.Context {
	return context.WithValue(ctx, contextKey{}, tc)
}

// FromContext extracts the validated tenant.Context from ctx.
// Returns (zero, false) if missing or if OrgID is nil (fail closed).
func FromContext(ctx context.Context) (Context, bool) {
	tc, ok := ctx.Value(contextKey{}).(Context)
	if !ok || tc.OrgID == uuid.Nil {
		return Context{}, false
	}
	return tc, true
}
