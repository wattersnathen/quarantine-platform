package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

const (
	serverName    = "quarantine-platform"
	serverVersion = "0.12.0"

	maxMCPBodyBytes = 1 << 20 // 1 MiB
)

// ProposeQuarantineArgs defines the MCP tool input schema for propose_quarantine.
// Agents can NEVER pass an approval/activation override—this tool ALWAYS enters PROPOSED_QUARANTINE
// and creates a human approval_requests row (Invariant #15).
type ProposeQuarantineArgs struct {
	TestSpecID        string   `json:"test_spec_id,omitempty" jsonschema:"UUID of an existing test_spec (optional if repo_id + file_path + test_title are provided)"`
	RepoID            string   `json:"repo_id,omitempty" jsonschema:"Repository UUID (required when test_spec_id is omitted)"`
	Suite             string   `json:"suite,omitempty" jsonschema:"Test suite name (e.g. e2e, unit)"`
	FilePath          string   `json:"file_path,omitempty" jsonschema:"Repository-relative spec file path (required when test_spec_id is omitted)"`
	DescribeHierarchy []string `json:"describe_hierarchy,omitempty" jsonschema:"Optional nested describe block names"`
	TestTitle         string   `json:"test_title,omitempty" jsonschema:"Test case title (required when test_spec_id is omitted)"`
	Variant           string   `json:"variant,omitempty" jsonschema:"Optional test variant (e.g. chromium, *)"`
	EnforcementMode   string   `json:"enforcement_mode,omitempty" jsonschema:"Optional requested enforcement mode: soft_fail or skip"`
	ReasonSummary     string   `json:"reason_summary" jsonschema:"Human-readable justification for proposing quarantine"`
	OwnerHandle       string   `json:"owner_handle,omitempty" jsonschema:"Optional suggested owner handle"`
	ErrorType         string   `json:"error_type,omitempty" jsonschema:"Optional raw error type from failing run"`
	ErrorMessage      string   `json:"error_message,omitempty" jsonschema:"Optional raw error message from failing run"`
	StackTrace        string   `json:"stack_trace,omitempty" jsonschema:"Optional raw stack trace from failing run"`
	FailedLocator     string   `json:"failed_locator,omitempty" jsonschema:"Optional failed Playwright locator"`
}

// SubmitDriftDiagnosisArgs defines the MCP tool input schema for submit_drift_diagnosis.
type SubmitDriftDiagnosisArgs struct {
	QuarantineRecordID string   `json:"quarantine_record_id" jsonschema:"UUID of the quarantine record"`
	DriftIncidentID    string   `json:"drift_incident_id" jsonschema:"UUID of the open/diagnosing drift incident"`
	Action             string   `json:"action,omitempty" jsonschema:"record_diagnosis (default), link_fix_pr, append_signature (human-only), or escalate_regression (human-only)"`
	DiagnosisSummary   string   `json:"diagnosis_summary" jsonschema:"Structured root-cause diagnosis summary or resolution notes"`
	SuspectedCategory  string   `json:"suspected_category,omitempty" jsonschema:"Optional category: flaky_test, infra_flake, product_regression, test_drift, or unknown"`
	Confidence         *float64 `json:"confidence,omitempty" jsonschema:"Optional diagnosis confidence score between 0.0 and 1.0"`
	RecommendedAction  string   `json:"recommended_action,omitempty" jsonschema:"Optional recommended human action (e.g. append_signature, escalate_regression, link_fix_pr)"`
	EvidenceLinks      []string `json:"evidence_links,omitempty" jsonschema:"Optional HTTPS links to logs, commits, or external observability traces"`
	FixPRURL           string   `json:"fix_pr_url,omitempty" jsonschema:"GitHub PR URL bound to the repository (required when action=link_fix_pr)"`
	TriggerBurnIn      *bool    `json:"trigger_burn_in,omitempty" jsonschema:"Optional: set true only if fix PR is already merged on default_branch"`
}

// TriggerDiagnosticRerunArgs defines the MCP tool input schema for trigger_diagnostic_rerun.
type TriggerDiagnosticRerunArgs struct {
	QuarantineRecordID string `json:"quarantine_record_id" jsonschema:"UUID of the quarantine record"`
	Ref                string `json:"ref,omitempty" jsonschema:"Optional git branch or commit SHA to reproduce against (defaults to repo default_branch)"`
	TargetIterations   *int32 `json:"target_iterations,omitempty" jsonschema:"Optional iteration count (defaults to 1)"`
	Reason             string `json:"reason,omitempty" jsonschema:"Reason for triggering a diagnostic trace rerun"`
}

// LinkRemediationPRArgs defines the MCP tool input schema for link_remediation_pr.
type LinkRemediationPRArgs struct {
	QuarantineRecordID string `json:"quarantine_record_id" jsonschema:"UUID of the quarantine record"`
	DriftIncidentID    string `json:"drift_incident_id,omitempty" jsonschema:"Optional drift incident UUID to resolve with link_fix_pr"`
	FixPRURL           string `json:"fix_pr_url" jsonschema:"GitHub PR URL matching the repository (https://github.com/owner/repo/pull/N)"`
	Notes              string `json:"notes,omitempty" jsonschema:"Optional summary of the remediation PR"`
	TriggerBurnIn      *bool  `json:"trigger_burn_in,omitempty" jsonschema:"Optional: set true only if the fix PR is already merged on default_branch"`
}

// RequestUnquarantineArgs defines the MCP tool input schema for request_unquarantine.
type RequestUnquarantineArgs struct {
	QuarantineRecordID string `json:"quarantine_record_id" jsonschema:"UUID of the quarantine record"`
	Reason             string `json:"reason,omitempty" jsonschema:"Why the spec is ready for Burn-In verification"`
	FixPRURL           string `json:"fix_pr_url,omitempty" jsonschema:"Optional GitHub PR URL for the fix"`
	TargetIterations   *int32 `json:"target_iterations,omitempty" jsonschema:"Optional Burn-In iteration count (subject to resolved policy minimum)"`
}

// NewHTTPHandler constructs the tenant-scoped Streamable HTTP MCP handler.
// It MUST be mounted behind tenant.AuthMiddlewareWithVerifier so every HTTP request
// carries a freshly validated tenant.Context. Running in Stateless mode guarantees zero
// cross-request session reuse and immediate enforcement of key revocation or token expiry.
// Every resource & tool delegates directly to quarantine.Service (Invariant #18 — zero raw SQL).
func NewHTTPHandler(qSvc *quarantine.Service) http.Handler {
	srv := newServer(qSvc)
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

func newServer(qSvc *quarantine.Service) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: serverVersion,
	}, nil)

	registerResources(s, qSvc)
	registerTools(s, qSvc)
	return s
}

func registerResources(s *mcp.Server, qSvc *quarantine.Service) {
	s.AddResourceTemplate(&mcp.ResourceTemplate{
		Name:        "active_repo_quarantines",
		Title:       "Active Repository Quarantines",
		Description: "List active quarantined test specs for a repository (accepts repo UUID or URL-encoded owner/repo).",
		URITemplate: "quarantine://repos/{repo}/active",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		tc, err := requireMCPReadScope(ctx)
		if err != nil {
			return nil, err
		}
		_ = tc

		uri := req.Params.URI
		repoRef, ok := parseRepoActiveURI(uri)
		if !ok {
			return nil, mcp.ResourceNotFoundError(uri)
		}

		res, err := qSvc.GetRepoActiveQuarantines(ctx, repoRef)
		if err != nil {
			if errors.Is(err, quarantine.ErrNotFound) {
				return nil, mcp.ResourceNotFoundError(uri)
			}
			return nil, err
		}
		return jsonResourceResult(uri, res)
	})

	s.AddResourceTemplate(&mcp.ResourceTemplate{
		Name:        "quarantine_diagnostic_bundle",
		Title:       "Quarantine Record Diagnostic Bundle",
		Description: "Complete diagnostic evidence bundle for a quarantine record: spec metadata, baseline failure signatures, recent run logs & normalized stacks, diagnostic_context, presigned Playwright trace URLs, drift incidents, reruns, and approvals.",
		URITemplate: "quarantine://records/{id}/bundle",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if _, err := requireMCPReadScope(ctx); err != nil {
			return nil, err
		}

		uri := req.Params.URI
		recordID, ok := parseRecordBundleURI(uri)
		if !ok {
			return nil, mcp.ResourceNotFoundError(uri)
		}

		bundle, err := qSvc.GetQuarantineDiagnosticBundle(ctx, recordID)
		if err != nil {
			if errors.Is(err, quarantine.ErrNotFound) {
				return nil, mcp.ResourceNotFoundError(uri)
			}
			return nil, err
		}
		return jsonResourceResult(uri, bundle)
	})
}

func registerTools(s *mcp.Server, qSvc *quarantine.Service) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "propose_quarantine",
		Description: "Propose quarantining a flaky test spec (enters PROPOSED_QUARANTINE and creates a human approval request; agents can never self-approve).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ProposeQuarantineArgs) (*mcp.CallToolResult, any, error) {
		if _, err := requireMCPProposeScope(ctx); err != nil {
			return nil, nil, err
		}

		var specIDPtr *uuid.UUID
		if s := strings.TrimSpace(in.TestSpecID); s != "" {
			parsed, err := uuid.Parse(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid test_spec_id: %w", err)
			}
			specIDPtr = &parsed
		}
		var repoIDPtr *uuid.UUID
		if s := strings.TrimSpace(in.RepoID); s != "" {
			parsed, err := uuid.Parse(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid repo_id: %w", err)
			}
			repoIDPtr = &parsed
		}

		var identity *fingerprint.TestIdentity
		if specIDPtr == nil {
			if strings.TrimSpace(in.FilePath) == "" || strings.TrimSpace(in.TestTitle) == "" {
				return nil, nil, errors.New("either test_spec_id or (repo_id + file_path + test_title) is required")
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
			return nil, nil, err
		}
		return jsonToolResult(detail)
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "submit_drift_diagnosis",
		Description: "Submit tenant-owned root-cause diagnosis findings on an open drift incident (claims DRIFT_DETECTED -> DIAGNOSING and records structured findings; human-only actions like append_signature or escalate_regression fail closed for agents).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in SubmitDriftDiagnosisArgs) (*mcp.CallToolResult, any, error) {
		if _, err := requireMCPProposeScope(ctx); err != nil {
			return nil, nil, err
		}
		recordID, err := uuid.Parse(strings.TrimSpace(in.QuarantineRecordID))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid quarantine_record_id: %w", err)
		}
		incidentID, err := uuid.Parse(strings.TrimSpace(in.DriftIncidentID))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid drift_incident_id: %w", err)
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
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "trigger_diagnostic_rerun",
		Description: "Trigger an on-demand DIAGNOSE re-run job (with Playwright tracing enabled) against a target branch or commit SHA.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in TriggerDiagnosticRerunArgs) (*mcp.CallToolResult, any, error) {
		if _, err := requireMCPProposeScope(ctx); err != nil {
			return nil, nil, err
		}
		recordID, err := uuid.Parse(strings.TrimSpace(in.QuarantineRecordID))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid quarantine_record_id: %w", err)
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
			return nil, nil, err
		}
		return jsonToolResult(job)
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "link_remediation_pr",
		Description: "Link a verified repository GitHub pull request URL to a quarantine record (moves QUARANTINED/DIAGNOSING -> CANDIDATE_RECOVERY; never unquarantines directly).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in LinkRemediationPRArgs) (*mcp.CallToolResult, any, error) {
		if _, err := requireMCPProposeScope(ctx); err != nil {
			return nil, nil, err
		}
		recordID, err := uuid.Parse(strings.TrimSpace(in.QuarantineRecordID))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid quarantine_record_id: %w", err)
		}
		var incidentIDPtr *uuid.UUID
		if s := strings.TrimSpace(in.DriftIncidentID); s != "" {
			parsed, pErr := uuid.Parse(s)
			if pErr != nil {
				return nil, nil, fmt.Errorf("invalid drift_incident_id: %w", pErr)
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
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "request_unquarantine",
		Description: "Initiate the verified default-branch Burn-In recovery workflow for a quarantined spec (enters CANDIDATE_RECOVERY + enqueues BURN_IN; never skips Burn-In or transitions directly to HEALTHY).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in RequestUnquarantineArgs) (*mcp.CallToolResult, any, error) {
		if _, err := requireMCPProposeScope(ctx); err != nil {
			return nil, nil, err
		}
		recordID, err := uuid.Parse(strings.TrimSpace(in.QuarantineRecordID))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid quarantine_record_id: %w", err)
		}
		res, err := qSvc.RequestUnquarantine(ctx, quarantine.RequestUnquarantineInput{
			QuarantineRecordID: recordID,
			Reason:             in.Reason,
			FixPRURL:           in.FixPRURL,
			TargetIterations:   in.TargetIterations,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})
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
	const prefix = "quarantine://repos/"
	const suffix = "/active"
	if !strings.HasPrefix(uri, prefix) || !strings.HasSuffix(uri, suffix) {
		return "", false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(uri, prefix), suffix)
	if raw == "" || strings.Contains(raw, "/") {
		return "", false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.TrimSpace(decoded) == "" || strings.ContainsRune(decoded, '\x00') {
		return "", false
	}
	return strings.TrimSpace(decoded), true
}

func parseRecordBundleURI(uri string) (uuid.UUID, bool) {
	const prefix = "quarantine://records/"
	const suffix = "/bundle"
	if !strings.HasPrefix(uri, prefix) || !strings.HasSuffix(uri, suffix) {
		return uuid.Nil, false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(uri, prefix), suffix)
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil || id == uuid.Nil {
		return uuid.Nil, false
	}
	return id, true
}

func jsonToolResult(payload any) (*mcp.CallToolResult, any, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal MCP tool JSON: %w", err)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(raw)},
		},
	}, nil, nil
}

func jsonResourceResult(uri string, payload any) (*mcp.ReadResourceResult, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal MCP resource JSON: %w", err)
	}
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{
			{
				URI:      uri,
				MIMEType: "application/json",
				Text:     string(raw),
			},
		},
	}, nil
}
