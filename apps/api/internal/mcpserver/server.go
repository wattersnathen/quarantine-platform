package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

const (
	serverName    = "quarantine-platform"
	serverVersion = "0.13.0"

	maxMCPBodyBytes = 1 << 20 // 1 MiB
)

// ProposeQuarantineArgs defines the MCP tool input schema for propose_quarantine.
// Agents can NEVER pass an approval/activation override—this tool ALWAYS enters PROPOSED_QUARANTINE
// and creates a human approval_requests row (Invariant #15).
type ProposeQuarantineArgs struct {
	TestSpecID              string   `json:"test_spec_id,omitempty" jsonschema:"UUID of an existing test_spec (optional if repo_id + file_path + test_title are provided)"`
	RepoID                  string   `json:"repo_id,omitempty" jsonschema:"Repository UUID (required when test_spec_id is omitted)"`
	Suite                   string   `json:"suite,omitempty" jsonschema:"Test suite name (e.g. e2e, unit)"`
	FilePath                string   `json:"file_path,omitempty" jsonschema:"Repository-relative spec file path (required when test_spec_id is omitted)"`
	DescribeHierarchy       []string `json:"describe_hierarchy,omitempty" jsonschema:"Optional nested describe block names"`
	TestTitle               string   `json:"test_title,omitempty" jsonschema:"Test case title (required when test_spec_id is omitted)"`
	Variant                 string   `json:"variant,omitempty" jsonschema:"Optional test variant (e.g. chromium, *)"`
	EnforcementMode         string   `json:"enforcement_mode,omitempty" jsonschema:"Optional requested enforcement mode: soft_fail or skip"`
	ReasonSummary           string   `json:"reason_summary" jsonschema:"Human-readable justification for proposing quarantine"`
	OwnerHandle             string   `json:"owner_handle,omitempty" jsonschema:"Optional suggested owner handle"`
	ErrorType               string   `json:"error_type,omitempty" jsonschema:"Optional raw error type from failing run"`
	ErrorMessage            string   `json:"error_message,omitempty" jsonschema:"Optional raw error message from failing run"`
	StackTrace              string   `json:"stack_trace,omitempty" jsonschema:"Optional raw stack trace from failing run"`
	FailedLocator           string   `json:"failed_locator,omitempty" jsonschema:"Optional failed Playwright locator"`
	TestRunID               string   `json:"test_run_id,omitempty" jsonschema:"Optional server-verifiable test_run UUID"`
	TriggerResultID         string   `json:"trigger_result_id,omitempty" jsonschema:"Optional server-verifiable test_run_result UUID"`
	CommitSHA               string   `json:"commit_sha,omitempty" jsonschema:"Optional commit SHA associated with the failing run"`
	AdvisoryAgentTokensUsed *int     `json:"agent_tokens_used,omitempty" jsonschema:"Optional advisory self-reported client token count for FinOps correlation"`
}

// SubmitDriftDiagnosisArgs defines the MCP tool input schema for submit_drift_diagnosis.
type SubmitDriftDiagnosisArgs struct {
	QuarantineRecordID      string   `json:"quarantine_record_id" jsonschema:"UUID of the quarantine record"`
	DriftIncidentID         string   `json:"drift_incident_id" jsonschema:"UUID of the open/diagnosing drift incident"`
	Action                  string   `json:"action,omitempty" jsonschema:"record_diagnosis (default), link_fix_pr, append_signature (human-only), or escalate_regression (human-only)"`
	DiagnosisSummary        string   `json:"diagnosis_summary" jsonschema:"Structured root-cause diagnosis summary or resolution notes"`
	SuspectedCategory       string   `json:"suspected_category,omitempty" jsonschema:"Optional category: flaky_test, infra_flake, product_regression, test_drift, or unknown"`
	Confidence              *float64 `json:"confidence,omitempty" jsonschema:"Optional diagnosis confidence score between 0.0 and 1.0"`
	RecommendedAction       string   `json:"recommended_action,omitempty" jsonschema:"Optional recommended human action (e.g. append_signature, escalate_regression, link_fix_pr)"`
	EvidenceLinks           []string `json:"evidence_links,omitempty" jsonschema:"Optional HTTPS links to logs, commits, or external observability traces"`
	FixPRURL                string   `json:"fix_pr_url,omitempty" jsonschema:"GitHub PR URL bound to the repository (required when action=link_fix_pr)"`
	TriggerBurnIn           *bool    `json:"trigger_burn_in,omitempty" jsonschema:"Optional: set true only if fix PR is already merged on default_branch"`
	TriggerResultID         string   `json:"trigger_result_id,omitempty" jsonschema:"Optional server-verifiable test_run_result UUID"`
	CommitSHA               string   `json:"commit_sha,omitempty" jsonschema:"Optional commit SHA analyzed"`
	AdvisoryAgentTokensUsed *int     `json:"agent_tokens_used,omitempty" jsonschema:"Optional advisory self-reported client token count"`
}

// TriggerDiagnosticRerunArgs defines the MCP tool input schema for trigger_diagnostic_rerun.
type TriggerDiagnosticRerunArgs struct {
	QuarantineRecordID      string `json:"quarantine_record_id" jsonschema:"UUID of the quarantine record"`
	Ref                     string `json:"ref,omitempty" jsonschema:"Optional git branch or commit SHA to reproduce against (defaults to repo default_branch)"`
	TargetIterations        *int32 `json:"target_iterations,omitempty" jsonschema:"Optional iteration count (defaults to 1)"`
	Reason                  string `json:"reason,omitempty" jsonschema:"Reason for triggering a diagnostic trace rerun"`
	AdvisoryAgentTokensUsed *int   `json:"agent_tokens_used,omitempty" jsonschema:"Optional advisory self-reported client token count"`
}

// LinkRemediationPRArgs defines the MCP tool input schema for link_remediation_pr.
type LinkRemediationPRArgs struct {
	QuarantineRecordID      string `json:"quarantine_record_id" jsonschema:"UUID of the quarantine record"`
	DriftIncidentID         string `json:"drift_incident_id,omitempty" jsonschema:"Optional drift incident UUID to resolve with link_fix_pr"`
	FixPRURL                string `json:"fix_pr_url" jsonschema:"GitHub PR URL matching the repository (https://github.com/owner/repo/pull/N)"`
	Notes                   string `json:"notes,omitempty" jsonschema:"Optional summary of the remediation PR"`
	TriggerBurnIn           *bool  `json:"trigger_burn_in,omitempty" jsonschema:"Optional: set true only if the fix PR is already merged on default_branch"`
	CommitSHA               string `json:"commit_sha,omitempty" jsonschema:"Optional remediation PR head commit SHA"`
	AdvisoryAgentTokensUsed *int   `json:"agent_tokens_used,omitempty" jsonschema:"Optional advisory self-reported client token count"`
}

// RequestUnquarantineArgs defines the MCP tool input schema for request_unquarantine.
type RequestUnquarantineArgs struct {
	QuarantineRecordID      string `json:"quarantine_record_id" jsonschema:"UUID of the quarantine record"`
	Reason                  string `json:"reason,omitempty" jsonschema:"Why the spec is ready for Burn-In verification"`
	FixPRURL                string `json:"fix_pr_url,omitempty" jsonschema:"Optional GitHub PR URL for the fix"`
	TargetIterations        *int32 `json:"target_iterations,omitempty" jsonschema:"Optional Burn-In iteration count (subject to resolved policy minimum)"`
	RerunJobID              string `json:"rerun_job_id,omitempty" jsonschema:"Optional reference to a prior diagnostic rerun job UUID"`
	AdvisoryAgentTokensUsed *int   `json:"agent_tokens_used,omitempty" jsonschema:"Optional advisory self-reported client token count"`
}

// DiagnoseRepoSetupArgs defines the MCP tool input schema for diagnose_repo_setup.
type DiagnoseRepoSetupArgs struct {
	Repo string `json:"repo" jsonschema:"Repository UUID or owner/repo full name"`
}

// GetAnalyticsOverviewArgs defines the MCP tool input schema for get_analytics_overview.
type GetAnalyticsOverviewArgs struct {
	Days   *int   `json:"days,omitempty" jsonschema:"Optional rolling UTC day window (1..365, default 30)"`
	RepoID string `json:"repo_id,omitempty" jsonschema:"Optional repository UUID filter"`
}

// ListPendingApprovalsArgs defines the MCP tool input schema for list_pending_approvals.
type ListPendingApprovalsArgs struct {
	RepoID      string `json:"repo_id,omitempty" jsonschema:"Optional repository UUID filter"`
	RequestType string `json:"request_type,omitempty" jsonschema:"Optional filter: QUARANTINE_PROPOSAL or UNQUARANTINE_PROPOSAL"`
	Limit       *int32 `json:"limit,omitempty" jsonschema:"Optional max rows (1..200, default 50)"`
}

// DraftPolicyChangeArgs defines the MCP tool input schema for draft_policy_change (dry-run only).
type DraftPolicyChangeArgs struct {
	Scope             string         `json:"scope,omitempty" jsonschema:"Target policy scope: repo (default) or org"`
	Repo              string         `json:"repo,omitempty" jsonschema:"Repository UUID or owner/repo (required when scope=repo)"`
	ProposedOverrides map[string]any `json:"proposed_overrides" jsonschema:"Sparse policy override fields to validate and preview with clamping (read-only dry-run)"`
	MergeExisting     bool           `json:"merge_existing,omitempty" jsonschema:"When true, overlays proposed_overrides onto currently stored org/repo overrides before validation"`
}

// NewHTTPHandler constructs the tenant-scoped Streamable HTTP MCP v2 handler.
// It MUST be mounted behind tenant.AuthMiddlewareWithVerifier so every HTTP request
// carries a freshly validated tenant.Context. Running in Stateless mode guarantees zero
// cross-request session reuse and immediate enforcement of key revocation or token expiry.
// Every resource & tool delegates directly to quarantine.Service (Invariant #18 — zero raw SQL).
func NewHTTPHandler(qSvc *quarantine.Service) http.Handler {
	srv := NewServer(qSvc)
	return mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		if _, ok := tenant.FromContext(r.Context()); !ok {
			return nil
		}
		return srv
	}, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: maxMCPBodyBytes,
	})
}

// NewServer constructs a Go MCP v2 server wired directly to quarantine.Service.
func NewServer(qSvc *quarantine.Service) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: serverVersion,
	}, nil)

	registerResources(s, qSvc)
	registerTools(s, qSvc)
	return s
}

// NewInMemoryClientSession creates an ephemeral, per-request in-memory MCP client session
// bound strictly to the validated caller's tenant.Context. Every resource read and tool call
// executes through the exact same MCP v2 server handlers, scope checks, WithTenantTx RLS,
// egress ceilings, and mcp_tool_invocations metering (Invariant #18).
func NewInMemoryClientSession(
	ctx context.Context,
	qSvc *quarantine.Service,
	tc tenant.Context,
	clientName string,
	clientVersion string,
) (*mcp.ClientSession, func() error, error) {
	if tc.OrgID == uuid.Nil {
		return nil, nil, tenant.ErrMissingTenantContext
	}
	srv := NewServer(qSvc)
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(mctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			return next(tenant.WithContext(mctx, tc), method, req)
		}
	})

	cTransport, sTransport := mcp.NewInMemoryTransports()
	serverSess, err := srv.Connect(tenant.WithContext(ctx, tc), sTransport, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("connect in-memory MCP server: %w", err)
	}

	client := mcp.NewClient(&mcp.Implementation{
		Name:    strings.TrimSpace(clientName),
		Version: strings.TrimSpace(clientVersion),
	}, nil)
	clientSess, err := client.Connect(ctx, cTransport, nil)
	if err != nil {
		_ = serverSess.Close()
		return nil, nil, fmt.Errorf("connect in-memory MCP client: %w", err)
	}

	closeFn := func() error {
		cErr := clientSess.Close()
		sErr := serverSess.Close()
		return errors.Join(cErr, sErr)
	}
	return clientSess, closeFn, nil
}

func registerResources(s *mcp.Server, qSvc *quarantine.Service) {
	s.AddResourceTemplate(&mcp.ResourceTemplate{
		Name:        "active_repo_quarantines",
		Title:       "Active Repository Quarantines",
		Description: "List active quarantined test specs for a repository (accepts repo UUID or URL-encoded owner/repo).",
		URITemplate: "quarantine://repos/{repo}/active",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		uri := req.Params.URI

		if _, err := requireMCPReadScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://repos/{repo}/active",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}

		repoRef, ok := parseRepoActiveURI(uri)
		if !ok {
			err := mcp.ResourceNotFoundError(uri)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://repos/{repo}/active",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}

		res, err := qSvc.GetRepoActiveQuarantines(ctx, repoRef)
		if err != nil {
			if errors.Is(err, quarantine.ErrNotFound) {
				err = mcp.ResourceNotFoundError(uri)
			}
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://repos/{repo}/active",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}
		repoID := res.RepoID
		if eg, egErr := qSvc.CheckMCPDailyEgressCeiling(ctx, &repoID); egErr == nil && !eg.Allowed {
			err := fmt.Errorf("%w: daily /mcp response token ceiling reached (%s scope: %d/%d)", quarantine.ErrMCPRateLimited, eg.Scope, eg.DailyTokensUsed, eg.DailyTokenCeiling)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://repos/{repo}/active", repoID: &repoID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}
		out, rawLen, err := jsonResourceResultWithLen(uri, res)
		recordMCP(ctx, qSvc, mcpRecordOpts{
			method: "resources/read", target: "quarantine://repos/{repo}/active",
			repoID: &repoID, clientName: clientName, clientVer: clientVer,
			started: started, reqBytes: len(uri), respBytes: rawLen, err: err,
		})
		return out, err
	})

	s.AddResourceTemplate(&mcp.ResourceTemplate{
		Name:        "repo_effective_policy",
		Title:       "Repository Effective Policy & Budgets",
		Description: "Live resolved policy snapshot (provenance, org hard ceilings, quarantine budget, and AI/MCP token budgets) for a repository (UUID or URL-encoded owner/repo).",
		URITemplate: "quarantine://repos/{repo}/policy",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		uri := req.Params.URI

		if _, err := requireMCPReadScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://repos/{repo}/policy",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}

		repoRef, ok := parseRepoPolicyURI(uri)
		if !ok {
			err := mcp.ResourceNotFoundError(uri)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://repos/{repo}/policy",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}

		res, err := qSvc.GetRepoPolicyResource(ctx, repoRef)
		if err != nil {
			if errors.Is(err, quarantine.ErrNotFound) {
				err = mcp.ResourceNotFoundError(uri)
			}
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://repos/{repo}/policy",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}
		repoID := res.RepoID
		if eg, egErr := qSvc.CheckMCPDailyEgressCeiling(ctx, &repoID); egErr == nil && !eg.Allowed {
			err := fmt.Errorf("%w: daily /mcp response token ceiling reached (%s scope: %d/%d)", quarantine.ErrMCPRateLimited, eg.Scope, eg.DailyTokensUsed, eg.DailyTokenCeiling)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://repos/{repo}/policy", repoID: &repoID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}
		out, rawLen, err := jsonResourceResultWithLen(uri, res)
		recordMCP(ctx, qSvc, mcpRecordOpts{
			method: "resources/read", target: "quarantine://repos/{repo}/policy",
			repoID: &repoID, clientName: clientName, clientVer: clientVer,
			started: started, reqBytes: len(uri), respBytes: rawLen, err: err,
		})
		return out, err
	})

	s.AddResourceTemplate(&mcp.ResourceTemplate{
		Name:        "quarantine_diagnostic_bundle",
		Title:       "Quarantine Record Diagnostic Bundle",
		Description: "Tiered diagnostic evidence bundle for a quarantine record (supports ?detail=summary or ?detail=full, deterministic etag/bundle_version, human_override transparency, and auto-compaction).",
		URITemplate: "quarantine://records/{id}/bundle{?detail}",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		uri := req.Params.URI

		if _, err := requireMCPReadScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://records/{id}/bundle",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}

		recordID, detailLevel, ok := parseRecordBundleURIWithDetail(uri)
		if !ok {
			err := mcp.ResourceNotFoundError(uri)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://records/{id}/bundle",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}

		// Atomic admission reservation (advisory lock + 15m loop guard + daily egress ceiling).
		rl, rlErr := qSvc.ReserveMCPRecordSlot(ctx, quarantine.RecordMCPInvocationInput{
			QuarantineRecordID: &recordID,
			ClientName:         clientName,
			ClientVersion:      clientVer,
			Method:             "resources/read",
			TargetName:         "quarantine://records/{id}/bundle",
			DetailLevel:        detailLevel,
			RequestBytes:       len(uri),
		})
		if rlErr == nil && !rl.Allowed {
			err := fmt.Errorf("%w: %s (record=%s)", quarantine.ErrMCPRateLimited, rl.Reason, recordID)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "resources/read", target: "quarantine://records/{id}/bundle", detailLevel: detailLevel,
				recordID: &recordID, clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}

		bundle, err := qSvc.GetQuarantineDiagnosticBundleWithDetail(ctx, recordID, detailLevel)
		if err != nil {
			var verifiedRecID *uuid.UUID
			if !errors.Is(err, quarantine.ErrNotFound) {
				verifiedRecID = &recordID
			}
			if errors.Is(err, quarantine.ErrNotFound) {
				err = mcp.ResourceNotFoundError(uri)
			}
			recordMCP(ctx, qSvc, mcpRecordOpts{
				invocationID: rl.InvocationID,
				method:       "resources/read", target: "quarantine://records/{id}/bundle", detailLevel: detailLevel,
				recordID: verifiedRecID, clientName: clientName, clientVer: clientVer, started: started, reqBytes: len(uri), err: err,
			})
			return nil, err
		}
		out, rawLen, err := jsonResourceResultWithLen(uri, bundle)
		repoID := bundle.Quarantine.RepoID
		recordMCP(ctx, qSvc, mcpRecordOpts{
			invocationID: rl.InvocationID,
			method:       "resources/read", target: "quarantine://records/{id}/bundle", detailLevel: bundle.DetailLevel,
			repoID: &repoID, recordID: &recordID, clientName: clientName, clientVer: clientVer,
			started: started, reqBytes: len(uri), respBytes: rawLen, err: err,
		})
		return out, err
	})
}

func registerTools(s *mcp.Server, qSvc *quarantine.Service) {
	// --- Read & Diagnostic Tools (quarantine:read) ---

	mcp.AddTool(s, &mcp.Tool{
		Name:        "diagnose_repo_setup",
		Description: "Inspect repository onboarding health: GitHub installation binding, webhook registration & path_prefixes, recent 7d ingest counts, quarantine/AI budgets, and actionable diagnostic findings.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in DiagnoseRepoSetupArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		if _, err := requireMCPReadScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "diagnose_repo_setup",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		diag, err := qSvc.DiagnoseRepoSetup(ctx, in.Repo)
		if err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "diagnose_repo_setup",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		repoID := diag.RepoID
		if eg, egErr := qSvc.CheckMCPDailyEgressCeiling(ctx, &repoID); egErr == nil && !eg.Allowed {
			err := fmt.Errorf("%w: daily /mcp response token ceiling reached (%s scope: %d/%d)", quarantine.ErrMCPRateLimited, eg.Scope, eg.DailyTokensUsed, eg.DailyTokenCeiling)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "diagnose_repo_setup", repoID: &repoID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		res, respBytes, err := jsonToolResultWithLen(diag)
		recordMCP(ctx, qSvc, mcpRecordOpts{
			method: "tools/call", target: "diagnose_repo_setup", repoID: &repoID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes, err: err,
		})
		return res, nil, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_analytics_overview",
		Description: "Retrieve tenant-scoped CI noise-saved, MTTU, active quarantine debt vs. budget, and SLA breach overview.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in GetAnalyticsOverviewArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		tc, err := requireMCPReadScope(ctx)
		if err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "get_analytics_overview",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		days := quarantine.DefaultAnalyticsWindowDays
		if in.Days != nil {
			days = *in.Days
		}
		var repoIDPtr *uuid.UUID
		if s := strings.TrimSpace(in.RepoID); s != "" {
			parsed, err := uuid.Parse(s)
			if err != nil {
				err = fmt.Errorf("invalid repo_id: %w", err)
				recordMCP(ctx, qSvc, mcpRecordOpts{
					method: "tools/call", target: "get_analytics_overview",
					clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
				})
				return nil, nil, err
			}
			repoIDPtr = &parsed
		}
		overview, err := qSvc.GetAnalyticsOverview(ctx, quarantine.AnalyticsOverviewInput{
			Days:   days,
			RepoID: repoIDPtr,
		})
		if err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "get_analytics_overview",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		effectiveRepoID := repoIDPtr
		if effectiveRepoID == nil && tc.RepoID != nil {
			effectiveRepoID = tc.RepoID
		}
		if eg, egErr := qSvc.CheckMCPDailyEgressCeiling(ctx, effectiveRepoID); egErr == nil && !eg.Allowed {
			err := fmt.Errorf("%w: daily /mcp response token ceiling reached (%s scope: %d/%d)", quarantine.ErrMCPRateLimited, eg.Scope, eg.DailyTokensUsed, eg.DailyTokenCeiling)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "get_analytics_overview", repoID: effectiveRepoID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		res, respBytes, err := jsonToolResultWithLen(overview)
		recordMCP(ctx, qSvc, mcpRecordOpts{
			method: "tools/call", target: "get_analytics_overview", repoID: effectiveRepoID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes, err: err,
		})
		return res, nil, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_pending_approvals",
		Description: "List pending human-in-the-loop (HITL) quarantine and unquarantine approval requests for the authenticated tenant.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ListPendingApprovalsArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		tc, err := requireMCPReadScope(ctx)
		if err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "list_pending_approvals",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		var repoIDPtr *uuid.UUID
		if s := strings.TrimSpace(in.RepoID); s != "" {
			parsed, err := uuid.Parse(s)
			if err != nil {
				err = fmt.Errorf("invalid repo_id: %w", err)
				recordMCP(ctx, qSvc, mcpRecordOpts{
					method: "tools/call", target: "list_pending_approvals",
					clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
				})
				return nil, nil, err
			}
			repoIDPtr = &parsed
		}
		limit := int32(50)
		if in.Limit != nil {
			limit = *in.Limit
		}
		items, err := qSvc.ListApprovals(ctx, quarantine.ListApprovalsFilter{
			RepoID:      repoIDPtr,
			Decision:    quarantine.ApprovalDecisionPending,
			RequestType: strings.TrimSpace(in.RequestType),
			Limit:       limit,
		})
		if err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "list_pending_approvals",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		// Use verified effective repo scope (repo-scoped credential or confirmed via returned items).
		var verifiedRepoID *uuid.UUID
		if tc.RepoID != nil {
			verifiedRepoID = tc.RepoID
		} else if len(items) > 0 && repoIDPtr != nil {
			verifiedRepoID = repoIDPtr
		}
		if eg, egErr := qSvc.CheckMCPDailyEgressCeiling(ctx, verifiedRepoID); egErr == nil && !eg.Allowed {
			err := fmt.Errorf("%w: daily /mcp response token ceiling reached (%s scope: %d/%d)", quarantine.ErrMCPRateLimited, eg.Scope, eg.DailyTokensUsed, eg.DailyTokenCeiling)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "list_pending_approvals", repoID: verifiedRepoID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		res, respBytes, err := jsonToolResultWithLen(map[string]any{
			"count": len(items),
			"items": items,
		})
		recordMCP(ctx, qSvc, mcpRecordOpts{
			method: "tools/call", target: "list_pending_approvals", repoID: verifiedRepoID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes, err: err,
		})
		return res, nil, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "draft_policy_change",
		Description: "Strictly read-only dry-run tool that validates a proposed org or repo policy override, computes the effective diff and org/platform hard-limit clamping preview, and returns apply instructions for human confirmation (never mutates policy).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in DraftPolicyChangeArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		if _, err := requireMCPReadScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "draft_policy_change",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		rawOverrides, err := json.Marshal(in.ProposedOverrides)
		if err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "draft_policy_change",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, fmt.Errorf("marshal proposed_overrides: %w", err)
		}
		draft, err := qSvc.DraftPolicyChange(ctx, quarantine.DraftPolicyChangeInput{
			Scope:             in.Scope,
			RepoRef:           in.Repo,
			ProposedOverrides: rawOverrides,
			MergeExisting:     in.MergeExisting,
		})
		if err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "draft_policy_change",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		if eg, egErr := qSvc.CheckMCPDailyEgressCeiling(ctx, draft.RepoID); egErr == nil && !eg.Allowed {
			err := fmt.Errorf("%w: daily /mcp response token ceiling reached (%s scope: %d/%d)", quarantine.ErrMCPRateLimited, eg.Scope, eg.DailyTokensUsed, eg.DailyTokenCeiling)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "draft_policy_change", repoID: draft.RepoID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		res, respBytes, err := jsonToolResultWithLen(draft)
		recordMCP(ctx, qSvc, mcpRecordOpts{
			method: "tools/call", target: "draft_policy_change", repoID: draft.RepoID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes, err: err,
		})
		return res, nil, err
	})

	// --- Mutation Tools (quarantine:propose or quarantine:approve; agents can never self-approve) ---

	mcp.AddTool(s, &mcp.Tool{
		Name:        "propose_quarantine",
		Description: "Propose quarantining a flaky test spec (enters PROPOSED_QUARANTINE and creates a human approval request; agents can never self-approve).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ProposeQuarantineArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		if _, err := requireMCPProposeScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "propose_quarantine",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalAdvisoryTokens(in.AdvisoryAgentTokensUsed); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "propose_quarantine",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalUUIDs(map[string]string{
			"test_run_id":       in.TestRunID,
			"trigger_result_id": in.TriggerResultID,
		}); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "propose_quarantine",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}

		var specIDPtr *uuid.UUID
		if s := strings.TrimSpace(in.TestSpecID); s != "" {
			parsed, err := uuid.Parse(s)
			if err != nil {
				err = fmt.Errorf("invalid test_spec_id: %w", err)
				recordMCP(ctx, qSvc, mcpRecordOpts{
					method: "tools/call", target: "propose_quarantine",
					clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
					advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
				})
				return nil, nil, err
			}
			specIDPtr = &parsed
		}
		var repoIDPtr *uuid.UUID
		if s := strings.TrimSpace(in.RepoID); s != "" {
			parsed, err := uuid.Parse(s)
			if err != nil {
				err = fmt.Errorf("invalid repo_id: %w", err)
				recordMCP(ctx, qSvc, mcpRecordOpts{
					method: "tools/call", target: "propose_quarantine",
					clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
					advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
				})
				return nil, nil, err
			}
			repoIDPtr = &parsed
		}

		var identity *fingerprint.TestIdentity
		if specIDPtr == nil {
			if strings.TrimSpace(in.FilePath) == "" || strings.TrimSpace(in.TestTitle) == "" {
				err := errors.New("either test_spec_id or (repo_id + file_path + test_title) is required")
				recordMCP(ctx, qSvc, mcpRecordOpts{
					method: "tools/call", target: "propose_quarantine", repoID: repoIDPtr,
					clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
					advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
				})
				return nil, nil, err
			}
			identity = &fingerprint.TestIdentity{
				Suite:             in.Suite,
				FilePath:          in.FilePath,
				DescribeHierarchy: in.DescribeHierarchy,
				TestTitle:         in.TestTitle,
				Variant:           in.Variant,
			}
		}

		var failInput *fingerprint.FailureInput
		if strings.TrimSpace(in.ErrorType) != "" || strings.TrimSpace(in.ErrorMessage) != "" ||
			strings.TrimSpace(in.StackTrace) != "" || strings.TrimSpace(in.FailedLocator) != "" {
			failInput = &fingerprint.FailureInput{
				ErrorType:     in.ErrorType,
				ErrorMessage:  in.ErrorMessage,
				StackTrace:    in.StackTrace,
				FailedLocator: in.FailedLocator,
			}
		}

		// Hard Invariant #15: MCP propose_quarantine ALWAYS submits Action="propose" (PROPOSED_QUARANTINE).
		detail, err := qSvc.CreateOrProposeQuarantine(ctx, quarantine.CreateQuarantineInput{
			Action:          "propose",
			TestSpecID:      specIDPtr,
			RepoID:          repoIDPtr,
			Identity:        identity,
			EnforcementMode: strings.TrimSpace(in.EnforcementMode),
			ReasonSummary:   in.ReasonSummary,
			OwnerHandle:     in.OwnerHandle,
			Failure:         failInput,
		})
		if err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "propose_quarantine",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		res, respBytes, err := jsonToolResultWithLen(detail)
		recID := detail.ID
		rid := detail.RepoID
		recordMCP(ctx, qSvc, mcpRecordOpts{
			method: "tools/call", target: "propose_quarantine", repoID: &rid, recordID: &recID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes,
			productive: err == nil, advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
		})
		return res, nil, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "submit_drift_diagnosis",
		Description: "Submit tenant-owned root-cause diagnosis findings on an open drift incident (claims DRIFT_DETECTED -> DIAGNOSING and records structured findings; human-only actions like append_signature or escalate_regression fail closed for agents).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SubmitDriftDiagnosisArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		if _, err := requireMCPProposeScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "submit_drift_diagnosis",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalAdvisoryTokens(in.AdvisoryAgentTokensUsed); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "submit_drift_diagnosis",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalUUIDs(map[string]string{"trigger_result_id": in.TriggerResultID}); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "submit_drift_diagnosis",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalAdvisoryTokens(in.AdvisoryAgentTokensUsed); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "trigger_diagnostic_rerun",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		recordID, err := uuid.Parse(strings.TrimSpace(in.QuarantineRecordID))
		if err != nil {
			err = fmt.Errorf("invalid quarantine_record_id: %w", err)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "submit_drift_diagnosis",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		incidentID, err := uuid.Parse(strings.TrimSpace(in.DriftIncidentID))
		if err != nil {
			err = fmt.Errorf("invalid drift_incident_id: %w", err)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "submit_drift_diagnosis",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		rl, rlErr := qSvc.ReserveMCPRecordSlot(ctx, quarantine.RecordMCPInvocationInput{
			QuarantineRecordID:      &recordID,
			ClientName:              clientName,
			ClientVersion:           clientVer,
			Method:                  "tools/call",
			TargetName:              "submit_drift_diagnosis",
			RequestBytes:            reqBytes,
			AdvisoryAgentTokensUsed: in.AdvisoryAgentTokensUsed,
		})
		if rlErr == nil && !rl.Allowed {
			err := fmt.Errorf("%w: %s (record=%s)", quarantine.ErrMCPRateLimited, rl.Reason, recordID)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "submit_drift_diagnosis", recordID: &recordID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}

		res, err := qSvc.SubmitDriftDiagnosis(ctx, quarantine.SubmitDriftDiagnosisInput{
			QuarantineRecordID: recordID,
			DriftIncidentID:    incidentID,
			Action:             in.Action,
			DiagnosisSummary:   in.DiagnosisSummary,
			SuspectedCategory:  in.SuspectedCategory,
			Confidence:         in.Confidence,
			RecommendedAction:  in.RecommendedAction,
			EvidenceLinks:      in.EvidenceLinks,
			FixPRURL:           in.FixPRURL,
			TriggerBurnIn:      in.TriggerBurnIn,
		})
		if err != nil {
			var verifiedRecID *uuid.UUID
			if !errors.Is(err, quarantine.ErrNotFound) {
				verifiedRecID = &recordID
			}
			recordMCP(ctx, qSvc, mcpRecordOpts{
				invocationID: rl.InvocationID,
				method:       "tools/call", target: "submit_drift_diagnosis", recordID: verifiedRecID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		out, respBytes, err := jsonToolResultWithLen(res)
		rid := res.Incident.RepoID
		recordMCP(ctx, qSvc, mcpRecordOpts{
			invocationID: rl.InvocationID,
			method:       "tools/call", target: "submit_drift_diagnosis", repoID: &rid, recordID: &recordID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes,
			productive: err == nil && res.ProgressMade, advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
		})
		return out, nil, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "trigger_diagnostic_rerun",
		Description: "Trigger an on-demand DIAGNOSE re-run job (with Playwright tracing enabled) against a target branch or commit SHA.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in TriggerDiagnosticRerunArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		if _, err := requireMCPProposeScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "trigger_diagnostic_rerun",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalAdvisoryTokens(in.AdvisoryAgentTokensUsed); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "trigger_diagnostic_rerun",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		recordID, err := uuid.Parse(strings.TrimSpace(in.QuarantineRecordID))
		if err != nil {
			err = fmt.Errorf("invalid quarantine_record_id: %w", err)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "trigger_diagnostic_rerun",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		rl, rlErr := qSvc.ReserveMCPRecordSlot(ctx, quarantine.RecordMCPInvocationInput{
			QuarantineRecordID:      &recordID,
			ClientName:              clientName,
			ClientVersion:           clientVer,
			Method:                  "tools/call",
			TargetName:              "trigger_diagnostic_rerun",
			RequestBytes:            reqBytes,
			AdvisoryAgentTokensUsed: in.AdvisoryAgentTokensUsed,
		})
		if rlErr == nil && !rl.Allowed {
			err := fmt.Errorf("%w: %s (record=%s)", quarantine.ErrMCPRateLimited, rl.Reason, recordID)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "trigger_diagnostic_rerun", recordID: &recordID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		reason := strings.TrimSpace(in.Reason)
		if reason == "" {
			reason = "mcp_diagnostic_rerun"
		}
		job, err := qSvc.CreateRerun(ctx, quarantine.CreateRerunInput{
			QuarantineRecordID: recordID,
			Mode:               quarantine.RerunModeDiagnose,
			Ref:                strings.TrimSpace(in.Ref),
			TargetIterations:   in.TargetIterations,
			TriggerReason:      reason,
		})
		if err != nil {
			var verifiedRecID *uuid.UUID
			if !errors.Is(err, quarantine.ErrNotFound) {
				verifiedRecID = &recordID
			}
			recordMCP(ctx, qSvc, mcpRecordOpts{
				invocationID: rl.InvocationID,
				method:       "tools/call", target: "trigger_diagnostic_rerun", recordID: verifiedRecID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		out, respBytes, err := jsonToolResultWithLen(job)
		rid := job.RepoID
		recordMCP(ctx, qSvc, mcpRecordOpts{
			invocationID: rl.InvocationID,
			method:       "tools/call", target: "trigger_diagnostic_rerun", repoID: &rid, recordID: &recordID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes,
			productive: err == nil, advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
		})
		return out, nil, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "link_remediation_pr",
		Description: "Link a verified repository GitHub pull request URL to a quarantine record (moves QUARANTINED/DIAGNOSING -> CANDIDATE_RECOVERY; never unquarantines directly).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in LinkRemediationPRArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		if _, err := requireMCPProposeScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "link_remediation_pr",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalAdvisoryTokens(in.AdvisoryAgentTokensUsed); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "link_remediation_pr",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalAdvisoryTokens(in.AdvisoryAgentTokensUsed); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "trigger_diagnostic_rerun",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		recordID, err := uuid.Parse(strings.TrimSpace(in.QuarantineRecordID))
		if err != nil {
			err = fmt.Errorf("invalid quarantine_record_id: %w", err)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "link_remediation_pr",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		rl, rlErr := qSvc.ReserveMCPRecordSlot(ctx, quarantine.RecordMCPInvocationInput{
			QuarantineRecordID:      &recordID,
			ClientName:              clientName,
			ClientVersion:           clientVer,
			Method:                  "tools/call",
			TargetName:              "link_remediation_pr",
			RequestBytes:            reqBytes,
			AdvisoryAgentTokensUsed: in.AdvisoryAgentTokensUsed,
		})
		if rlErr == nil && !rl.Allowed {
			err := fmt.Errorf("%w: %s (record=%s)", quarantine.ErrMCPRateLimited, rl.Reason, recordID)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "link_remediation_pr", recordID: &recordID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		var incidentIDPtr *uuid.UUID
		if s := strings.TrimSpace(in.DriftIncidentID); s != "" {
			parsed, pErr := uuid.Parse(s)
			if pErr != nil {
				err = fmt.Errorf("invalid drift_incident_id: %w", pErr)
				recordMCP(ctx, qSvc, mcpRecordOpts{
					invocationID: rl.InvocationID,
					method:       "tools/call", target: "link_remediation_pr", recordID: &recordID,
					clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
					advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
				})
				return nil, nil, err
			}
			incidentIDPtr = &parsed
		}
		res, err := qSvc.LinkRemediationPR(ctx, quarantine.LinkRemediationPRInput{
			QuarantineRecordID: recordID,
			DriftIncidentID:    incidentIDPtr,
			FixPRURL:           in.FixPRURL,
			Notes:              in.Notes,
			TriggerBurnIn:      in.TriggerBurnIn,
		})
		if err != nil {
			var verifiedRecID *uuid.UUID
			if !errors.Is(err, quarantine.ErrNotFound) {
				verifiedRecID = &recordID
			}
			recordMCP(ctx, qSvc, mcpRecordOpts{
				invocationID: rl.InvocationID,
				method:       "tools/call", target: "link_remediation_pr", recordID: verifiedRecID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		out, respBytes, err := jsonToolResultWithLen(res)
		rid := res.Detail.RepoID
		recordMCP(ctx, qSvc, mcpRecordOpts{
			invocationID: rl.InvocationID,
			method:       "tools/call", target: "link_remediation_pr", repoID: &rid, recordID: &recordID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes,
			productive: err == nil && res.ProgressMade, advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
		})
		return out, nil, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "request_unquarantine",
		Description: "Initiate the verified default-branch Burn-In recovery workflow for a quarantined spec (enters CANDIDATE_RECOVERY + enqueues BURN_IN; never skips Burn-In or transitions directly to HEALTHY).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in RequestUnquarantineArgs) (*mcp.CallToolResult, any, error) {
		started := time.Now()
		clientName, clientVer := extractClientInfo(req.Session)
		reqBytes := estimateStructBytes(in)

		if _, err := requireMCPProposeScope(ctx); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "request_unquarantine",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalAdvisoryTokens(in.AdvisoryAgentTokensUsed); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "request_unquarantine",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalUUIDs(map[string]string{"rerun_job_id": in.RerunJobID}); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "request_unquarantine",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		if err := validateOptionalAdvisoryTokens(in.AdvisoryAgentTokensUsed); err != nil {
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "trigger_diagnostic_rerun",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, err: err,
			})
			return nil, nil, err
		}
		recordID, err := uuid.Parse(strings.TrimSpace(in.QuarantineRecordID))
		if err != nil {
			err = fmt.Errorf("invalid quarantine_record_id: %w", err)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "request_unquarantine",
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		rl, rlErr := qSvc.ReserveMCPRecordSlot(ctx, quarantine.RecordMCPInvocationInput{
			QuarantineRecordID:      &recordID,
			ClientName:              clientName,
			ClientVersion:           clientVer,
			Method:                  "tools/call",
			TargetName:              "request_unquarantine",
			RequestBytes:            reqBytes,
			AdvisoryAgentTokensUsed: in.AdvisoryAgentTokensUsed,
		})
		if rlErr == nil && !rl.Allowed {
			err := fmt.Errorf("%w: %s (record=%s)", quarantine.ErrMCPRateLimited, rl.Reason, recordID)
			recordMCP(ctx, qSvc, mcpRecordOpts{
				method: "tools/call", target: "request_unquarantine", recordID: &recordID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		res, err := qSvc.RequestUnquarantine(ctx, quarantine.RequestUnquarantineInput{
			QuarantineRecordID: recordID,
			Reason:             in.Reason,
			FixPRURL:           in.FixPRURL,
			TargetIterations:   in.TargetIterations,
		})
		if err != nil {
			var verifiedRecID *uuid.UUID
			if !errors.Is(err, quarantine.ErrNotFound) {
				verifiedRecID = &recordID
			}
			recordMCP(ctx, qSvc, mcpRecordOpts{
				invocationID: rl.InvocationID,
				method:       "tools/call", target: "request_unquarantine", recordID: verifiedRecID,
				clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes,
				advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
			})
			return nil, nil, err
		}
		out, respBytes, err := jsonToolResultWithLen(res)
		rid := res.Detail.RepoID
		recordMCP(ctx, qSvc, mcpRecordOpts{
			invocationID: rl.InvocationID,
			method:       "tools/call", target: "request_unquarantine", repoID: &rid, recordID: &recordID,
			clientName: clientName, clientVer: clientVer, started: started, reqBytes: reqBytes, respBytes: respBytes,
			productive: err == nil, advisoryTokens: in.AdvisoryAgentTokensUsed, err: err,
		})
		return out, nil, err
	})
}

type mcpRecordOpts struct {
	invocationID   uuid.UUID
	method         string
	target         string
	detailLevel    string
	repoID         *uuid.UUID
	recordID       *uuid.UUID
	clientName     string
	clientVer      string
	started        time.Time
	reqBytes       int
	respBytes      int
	productive     bool
	advisoryTokens *int
	err            error
}

func recordMCP(ctx context.Context, qSvc *quarantine.Service, opts mcpRecordOpts) {
	if qSvc == nil {
		return
	}
	if _, ok := tenant.FromContext(ctx); !ok {
		return
	}
	status, errCode := classifyMCPError(opts.err)
	// Use WithoutCancel with a short bound so metering succeeds even if client disconnects mid-response.
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	in := quarantine.RecordMCPInvocationInput{
		RepoID:                  opts.repoID,
		QuarantineRecordID:      opts.recordID,
		ClientName:              opts.clientName,
		ClientVersion:           opts.clientVer,
		Method:                  opts.method,
		TargetName:              opts.target,
		DetailLevel:             opts.detailLevel,
		RequestBytes:            opts.reqBytes,
		ResponseBytes:           opts.respBytes,
		EstimatedResponseTokens: telemetry.EstimateTextTokens(opts.respBytes),
		LatencyMs:               int(time.Since(opts.started).Milliseconds()),
		Status:                  status,
		ErrorCode:               errCode,
		ProductiveTransition:    opts.productive,
		AdvisoryAgentTokensUsed: opts.advisoryTokens,
	}
	if opts.invocationID != uuid.Nil {
		_ = qSvc.FinalizeMCPInvocation(recCtx, opts.invocationID, in)
		return
	}
	_ = qSvc.RecordMCPInvocation(recCtx, in)
}

func classifyMCPError(err error) (status string, errCode string) {
	if err == nil {
		return "ok", ""
	}
	switch {
	case errors.Is(err, quarantine.ErrMCPRateLimited):
		return "429_rate_limited", "rate_limited"
	case errors.Is(err, quarantine.ErrAgentApprovalForbidden),
		errors.Is(err, quarantine.ErrHumanApprovalRequired),
		errors.Is(err, quarantine.ErrMissingApprovalScope),
		errors.Is(err, quarantine.ErrRepoScopeMismatch),
		errors.Is(err, quarantine.ErrRecordScopeMismatch),
		strings.Contains(strings.ToLower(err.Error()), "forbidden"):
		return "403_forbidden", "forbidden"
	case errors.Is(err, quarantine.ErrNotFound),
		strings.Contains(strings.ToLower(err.Error()), "not found"):
		return "404_not_found", "not_found"
	case errors.Is(err, quarantine.ErrInvalidTransition),
		errors.Is(err, quarantine.ErrActiveQuarantineExists),
		errors.Is(err, quarantine.ErrRecordAlreadyResolved),
		errors.Is(err, quarantine.ErrBudgetExceeded),
		errors.Is(err, quarantine.ErrBurnInNotVerified),
		errors.Is(err, quarantine.ErrActiveRerunExists),
		errors.Is(err, quarantine.ErrDriftIncidentAlreadyResolved),
		errors.Is(err, quarantine.ErrApprovalRequestAlreadyDecided):
		return "409_conflict", "conflict"
	default:
		return "error", "error"
	}
}

func extractClientInfo(sess *mcp.ServerSession) (string, string) {
	if sess == nil {
		return "", ""
	}
	initParams := sess.InitializeParams()
	if initParams == nil || initParams.ClientInfo == nil {
		return "", ""
	}
	return initParams.ClientInfo.Name, initParams.ClientInfo.Version
}

func validateOptionalAdvisoryTokens(v *int) error {
	if v == nil {
		return nil
	}
	if *v < 0 || *v > math.MaxInt32 {
		return fmt.Errorf("invalid agent_tokens_used: must be between 0 and %d", math.MaxInt32)
	}
	return nil
}

func validateOptionalUUIDs(fields map[string]string) error {
	for k, v := range fields {
		s := strings.TrimSpace(v)
		if s == "" {
			continue
		}
		if id, err := uuid.Parse(s); err != nil || id == uuid.Nil {
			return fmt.Errorf("invalid %s: must be a valid non-nil UUID", k)
		}
	}
	return nil
}

func estimateStructBytes(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}

func requireMCPReadScope(ctx context.Context) (tenant.Context, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return tenant.Context{}, tenant.ErrMissingTenantContext
	}
	if !tc.HasScope(quarantine.ScopeQuarantineRead) {
		return tenant.Context{}, errors.New("forbidden: missing required scope quarantine:read")
	}
	return tc, nil
}

func requireMCPProposeScope(ctx context.Context) (tenant.Context, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return tenant.Context{}, tenant.ErrMissingTenantContext
	}
	if !tc.HasScope(quarantine.ScopeQuarantinePropose) && !tc.HasScope(quarantine.ScopeQuarantineApprove) {
		return tenant.Context{}, errors.New("forbidden: missing required scope quarantine:propose or quarantine:approve")
	}
	return tc, nil
}

func parseRepoActiveURI(uri string) (string, bool) {
	return parseRepoSuffixURI(uri, "/active")
}

func parseRepoPolicyURI(uri string) (string, bool) {
	return parseRepoSuffixURI(uri, "/policy")
}

func parseRepoSuffixURI(uri, suffix string) (string, bool) {
	const prefix = "quarantine://repos/"
	if !strings.HasPrefix(uri, prefix) || !strings.HasSuffix(uri, suffix) {
		return "", false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(uri, prefix), suffix)
	if raw == "" || strings.Contains(raw, "/") || strings.Contains(raw, "?") {
		return "", false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.TrimSpace(decoded) == "" || strings.ContainsRune(decoded, '\x00') {
		return "", false
	}
	return strings.TrimSpace(decoded), true
}

func parseRecordBundleURI(uri string) (uuid.UUID, bool) {
	id, _, ok := parseRecordBundleURIWithDetail(uri)
	return id, ok
}

func parseRecordBundleURIWithDetail(uri string) (uuid.UUID, string, bool) {
	const prefix = "quarantine://records/"
	const suffix = "/bundle"

	baseURI := uri
	detail := ""
	if idx := strings.IndexByte(uri, '?'); idx >= 0 {
		baseURI = uri[:idx]
		rawQuery := uri[idx+1:]
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return uuid.Nil, "", false
		}
		for k := range q {
			if k != "detail" {
				return uuid.Nil, "", false
			}
		}
		detail = strings.ToLower(strings.TrimSpace(q.Get("detail")))
		if detail != "" && detail != "summary" && detail != "full" {
			return uuid.Nil, "", false
		}
	}

	if !strings.HasPrefix(baseURI, prefix) || !strings.HasSuffix(baseURI, suffix) {
		return uuid.Nil, "", false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(baseURI, prefix), suffix)
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil || id == uuid.Nil {
		return uuid.Nil, "", false
	}
	return id, detail, true
}

func jsonToolResultWithLen(payload any) (*mcp.CallToolResult, int, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, fmt.Errorf("marshal MCP tool JSON: %w", err)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(raw)},
		},
	}, len(raw), nil
}

func jsonResourceResultWithLen(uri string, payload any) (*mcp.ReadResourceResult, int, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, fmt.Errorf("marshal MCP resource JSON: %w", err)
	}
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{
			{
				URI:      uri,
				MIMEType: "application/json",
				Text:     string(raw),
			},
		},
	}, len(raw), nil
}
