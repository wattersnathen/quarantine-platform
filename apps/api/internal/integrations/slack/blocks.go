package slack

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Interactive Slack Block Kit action IDs handled by POST /api/v1/webhooks/slack/interactions.
const (
	ActionApproveSoftFail      = "quarantine_approve_soft_fail"
	ActionApproveSkip          = "quarantine_approve_skip"
	ActionRejectProposal       = "quarantine_reject"
	ActionDriftClaim           = "drift_claim"
	ActionDriftDispatchAgent   = "drift_dispatch_agent"
	ActionDriftAppendSignature = "drift_append_signature"
	ActionUnquarantineApprove  = "unquarantine_approve"
	ActionUnquarantineReject   = "unquarantine_reject"
	ActionAutonomyRevertUndo   = "autonomy_revert_undo"
)

// ActionValue is the structured button payload embedded in Slack Block Kit interactive buttons.
type ActionValue struct {
	QuarantineRecordID string `json:"quarantine_record_id"`
	DriftIncidentID    string `json:"drift_incident_id,omitempty"`
	RecoveryCycle      *int32 `json:"recovery_cycle,omitempty"`
}

// CardContext carries sanitized display fields for rendering Block Kit cards.
type CardContext struct {
	QuarantineRecordID uuid.UUID
	DriftIncidentID    *uuid.UUID
	RecoveryCycle      *int32
	RepoFullName       string
	Suite              string
	CanonicalName      string
	FilePath           string
	VariantKey         string
	EnforcementMode    string
	ReasonSummary      string
	OwnerHandle        string
	OwnerTeam          string
	SLATier            int16
	SLATargetRole      string
	SLADueAt           *time.Time
	DriftVerdict       string
	DriftSummary       string
	AppBaseURL         string
}

func marshalActionValue(recordID uuid.UUID, incidentID *uuid.UUID, recoveryCycle *int32) string {
	val := ActionValue{
		QuarantineRecordID: recordID.String(),
		RecoveryCycle:      recoveryCycle,
	}
	if incidentID != nil && *incidentID != uuid.Nil {
		val.DriftIncidentID = incidentID.String()
	}
	raw, _ := json.Marshal(val)
	return string(raw)
}

// BuildProposalCard constructs the interactive Slack Block Kit card for quarantine.proposed.
func BuildProposalCard(c CardContext) (string, []map[string]any) {
	val := marshalActionValue(c.QuarantineRecordID, nil, nil)
	specLabel := formatSpecLabel(c)
	fallback := fmt.Sprintf("Quarantine Proposal: %s (%s)", c.CanonicalName, c.RepoFullName)

	blocks := []map[string]any{
		headerBlock("Quarantine Proposal Needs Approval"),
		sectionBlock(fmt.Sprintf("*Spec:* %s\n*Repo:* `%s` | *Suite:* `%s`\n*Reason:* %s",
			escapeMrkdwn(specLabel),
			escapeMrkdwn(c.RepoFullName),
			escapeMrkdwn(c.Suite),
			escapeMrkdwn(truncateText(c.ReasonSummary, 300)),
		)),
		actionsBlock(
			buttonBlock("Approve Soft-Fail", ActionApproveSoftFail, val, "primary"),
			buttonBlock("Approve Skip", ActionApproveSkip, val, ""),
			buttonBlock("Reject", ActionRejectProposal, val, "danger"),
		),
	}
	return fallback, blocks
}

// BuildAutoQuarantinedCard constructs the interactive Slack Block Kit notification for
// quarantine.autonomy.activated (Tier 2 auto_soft_fail) with a 1-click Revert / Undo button.
func BuildAutoQuarantinedCard(c CardContext) (string, []map[string]any) {
	val := marshalActionValue(c.QuarantineRecordID, nil, nil)
	specLabel := formatSpecLabel(c)
	mode := strings.TrimSpace(c.EnforcementMode)
	if mode == "" {
		mode = "soft_fail"
	}
	fallback := fmt.Sprintf("Auto-Quarantined (%s): %s (%s)", escapeMrkdwn(mode), escapeMrkdwn(c.CanonicalName), escapeMrkdwn(c.RepoFullName))

	actionElems := []map[string]any{
		buttonBlock("Revert / Undo Auto-Quarantine", ActionAutonomyRevertUndo, val, "danger"),
	}
	if specURL := safeHTTPSPath(c.AppBaseURL, "/"); specURL != "" {
		actionElems = append(actionElems, map[string]any{
			"type": "button",
			"text": map[string]any{"type": "plain_text", "text": "Inspect"},
			"url":  specURL,
		})
	}

	blocks := []map[string]any{
		headerBlock("Spec Auto-Quarantined (Soft-Fail)"),
		sectionBlock(fmt.Sprintf("*Spec:* %s\n*Repo:* `%s` | *Suite:* `%s` | *Mode:* `%s`\n*Reason:* %s\nClick *Revert / Undo Auto-Quarantine* to restore this spec to `HEALTHY` and start a cooldown.",
			escapeMrkdwn(specLabel),
			escapeMrkdwn(c.RepoFullName),
			escapeMrkdwn(c.Suite),
			escapeMrkdwn(mode),
			escapeMrkdwn(truncateText(c.ReasonSummary, 300)),
		)),
		actionsBlock(actionElems...),
	}
	return fallback, blocks
}

// BuildDriftCard constructs the interactive Slack Block Kit card for quarantine.drift.detected.
func BuildDriftCard(c CardContext) (string, []map[string]any) {
	hasIncident := c.DriftIncidentID != nil && *c.DriftIncidentID != uuid.Nil
	val := marshalActionValue(c.QuarantineRecordID, c.DriftIncidentID, nil)
	specLabel := formatSpecLabel(c)
	fallback := fmt.Sprintf("Failure Drift Detected: %s (%s)", c.CanonicalName, c.RepoFullName)

	summary := strings.TrimSpace(c.DriftSummary)
	if summary == "" {
		summary = "Unrecognized failure signature observed on quarantined spec."
	}
	verdict := strings.TrimSpace(c.DriftVerdict)
	if verdict == "" {
		verdict = "NEW_FAILURE_SIGNATURE"
	}

	var actionElems []map[string]any
	if hasIncident {
		actionElems = append(actionElems,
			buttonBlock("Claim Diagnosis", ActionDriftClaim, val, "primary"),
			buttonBlock("Dispatch Agent", ActionDriftDispatchAgent, val, ""),
			buttonBlock("Append Known Flake", ActionDriftAppendSignature, val, ""),
		)
	}
	if workbenchURL := safeHTTPSPath(c.AppBaseURL, "/drift"); workbenchURL != "" {
		if hasIncident {
			workbenchURL = safeHTTPSPath(c.AppBaseURL, "/drift/"+c.DriftIncidentID.String())
		}
		actionElems = append(actionElems, map[string]any{
			"type": "button",
			"text": map[string]any{"type": "plain_text", "text": "Open Workbench"},
			"url":  workbenchURL,
		})
	}

	blocks := []map[string]any{
		headerBlock("Failure Drift Detected"),
		sectionBlock(fmt.Sprintf("*Spec:* %s\n*Repo:* `%s` | *Verdict:* `%s`\n*Summary:* %s",
			escapeMrkdwn(specLabel),
			escapeMrkdwn(c.RepoFullName),
			escapeMrkdwn(verdict),
			escapeMrkdwn(truncateText(summary, 300)),
		)),
	}
	if len(actionElems) > 0 {
		blocks = append(blocks, map[string]any{
			"type":     "actions",
			"elements": actionElems,
		})
	}
	return fallback, blocks
}

// BuildBurnInPassedCard constructs the interactive Slack Block Kit card for quarantine.burnin.passed.
func BuildBurnInPassedCard(c CardContext) (string, []map[string]any) {
	val := marshalActionValue(c.QuarantineRecordID, nil, c.RecoveryCycle)
	specLabel := formatSpecLabel(c)
	fallback := fmt.Sprintf("Burn-In Passed — Ready to Unquarantine: %s (%s)", c.CanonicalName, c.RepoFullName)

	blocks := []map[string]any{
		headerBlock("Burn-In Verification Passed"),
		sectionBlock(fmt.Sprintf("*Spec:* %s\n*Repo:* `%s` | *Mode:* `%s`\nAll required Burn-In iterations passed cleanly. Approve to return this spec to `HEALTHY`.",
			escapeMrkdwn(specLabel),
			escapeMrkdwn(c.RepoFullName),
			escapeMrkdwn(c.EnforcementMode),
		)),
		actionsBlock(
			buttonBlock("Approve Unquarantine", ActionUnquarantineApprove, val, "primary"),
			buttonBlock("Keep Quarantined", ActionUnquarantineReject, val, "danger"),
		),
	}
	return fallback, blocks
}

// BuildSLABreachCard constructs the Slack Block Kit escalation nudge for quarantine.sla.breached
// (Tier 1: Owner -> Tier 2: Team -> Tier 3: Engineering Manager).
func BuildSLABreachCard(c CardContext) (string, []map[string]any) {
	specLabel := formatSpecLabel(c)
	role := strings.TrimSpace(c.SLATargetRole)
	if role == "" {
		role = "Owner"
	}
	owner := strings.TrimSpace(c.OwnerHandle)
	if owner == "" {
		owner = "unassigned"
	}
	team := strings.TrimSpace(c.OwnerTeam)
	if team == "" {
		team = "unassigned"
	}
	dueStr := "unknown"
	if c.SLADueAt != nil {
		dueStr = c.SLADueAt.UTC().Format(time.RFC3339)
	}

	fallback := fmt.Sprintf("Quarantine SLA Breached (Tier %d — %s): %s (%s)", c.SLATier, escapeMrkdwn(role), escapeMrkdwn(c.CanonicalName), escapeMrkdwn(c.RepoFullName))
	blocks := []map[string]any{
		headerBlock(fmt.Sprintf("Quarantine SLA Breached — Tier %d (%s)", c.SLATier, role)),
		sectionBlock(fmt.Sprintf("*Spec:* %s\n*Repo:* `%s` | *Owner:* `%s` | *Team:* `%s`\n*SLA Due:* `%s`\n*Reason:* %s",
			escapeMrkdwn(specLabel),
			escapeMrkdwn(c.RepoFullName),
			escapeMrkdwn(owner),
			escapeMrkdwn(team),
			escapeMrkdwn(dueStr),
			escapeMrkdwn(truncateText(c.ReasonSummary, 300)),
		)),
	}
	if specURL := safeHTTPSPath(c.AppBaseURL, "/"); specURL != "" {
		blocks = append(blocks, actionsBlock(map[string]any{
			"type": "button",
			"text": map[string]any{"type": "plain_text", "text": "Open Quarantine Queue"},
			"url":  specURL,
		}))
	}
	return fallback, blocks
}

const (
	maxSlackSectionRunes = 2950 // Slack hard limit is 3000 characters for section mrkdwn text.
	maxSlackLabelRunes   = 250
)

func formatSpecLabel(c CardContext) string {
	label := strings.TrimSpace(c.CanonicalName)
	if label == "" {
		label = strings.TrimSpace(c.FilePath)
	}
	if v := strings.TrimSpace(c.VariantKey); v != "" && v != "*" {
		label += " [" + v + "]"
	}
	return truncateText(label, maxSlackLabelRunes)
}

func headerBlock(text string) map[string]any {
	return map[string]any{
		"type": "header",
		"text": map[string]any{
			"type":  "plain_text",
			"text":  truncateText(text, 150),
			"emoji": false,
		},
	}
}

func sectionBlock(mrkdwn string) map[string]any {
	return map[string]any{
		"type": "section",
		"text": map[string]any{
			"type": "mrkdwn",
			"text": truncateText(mrkdwn, maxSlackSectionRunes),
		},
	}
}

func actionsBlock(elements ...map[string]any) map[string]any {
	return map[string]any{
		"type":     "actions",
		"elements": elements,
	}
}

func buttonBlock(label, actionID, value, style string) map[string]any {
	btn := map[string]any{
		"type":      "button",
		"action_id": actionID,
		"value":     value,
		"text": map[string]any{
			"type":  "plain_text",
			"text":  label,
			"emoji": false,
		},
	}
	if style != "" {
		btn["style"] = style
	}
	return btn
}

// escapeMrkdwn neutralizes Slack mrkdwn control characters (<, >, &) to prevent link/mention injection.
func escapeMrkdwn(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func truncateText(s string, maxChars int) string {
	runes := []rune(strings.TrimSpace(s))
	if len(runes) <= maxChars {
		return string(runes)
	}
	return string(runes[:maxChars-1]) + "…"
}

func safeHTTPSPath(baseURL, suffix string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	return trimmed + suffix
}
