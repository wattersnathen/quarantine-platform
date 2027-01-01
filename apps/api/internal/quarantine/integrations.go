package quarantine

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/jira"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/slack"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	IntegrationProviderSlack = "slack"
	IntegrationProviderJira  = "jira"
)

var (
	ErrExternalTenantAlreadyBound       = errors.New("external_tenant_id is already bound to another organization")
	ErrExternalTenantVerificationFailed = errors.New("external tenant ownership verification failed")
	ErrWebhookUnauthorized              = errors.New("webhook authentication failed")
	ErrEncryptionNotConfigured          = secrets.ErrEncryptionNotConfigured
)

// SlackCredentials is the JSON structure encrypted at rest in integration_configs.encrypted_credentials
// for provider="slack".
type SlackCredentials struct {
	BotToken      string `json:"bot_token"`
	SigningSecret string `json:"signing_secret"`
}

// SlackSettings holds non-secret per-org Slack routing and authorization preferences.
// AllowedApproverUserIDs is fail-closed: only listed Slack user IDs receive quarantine:approve scope.
type SlackSettings struct {
	DefaultChannel         string   `json:"default_channel"`
	EscalationTeamChannel  string   `json:"escalation_team_channel,omitempty"`
	EscalationEMChannel    string   `json:"escalation_em_channel,omitempty"`
	AppBaseURL             string   `json:"app_base_url,omitempty"`
	AllowedApproverUserIDs []string `json:"allowed_approver_user_ids,omitempty"`
}

// JiraCredentials is the JSON structure encrypted at rest in integration_configs.encrypted_credentials
// for provider="jira".
type JiraCredentials struct {
	Email         string `json:"email"`
	APIToken      string `json:"api_token"`
	WebhookSecret string `json:"webhook_secret"`
}

// JiraSettings holds non-secret per-org Jira project and Done-status detection config.
type JiraSettings struct {
	ProjectKey           string   `json:"project_key"`
	IssueType            string   `json:"issue_type,omitempty"`
	DoneStatuses         []string `json:"done_statuses,omitempty"`
	DoneStatusCategories []string `json:"done_status_categories,omitempty"`
}

// IntegrationConfigDTO is the sanitized API response for GET/PUT /api/v1/integrations/{provider}.
// Raw secret credentials are NEVER returned.
type IntegrationConfigDTO struct {
	ID                    uuid.UUID       `json:"id"`
	OrgID                 uuid.UUID       `json:"org_id"`
	Provider              string          `json:"provider"`
	ExternalTenantID      string          `json:"external_tenant_id"`
	BaseURL               string          `json:"base_url"`
	Settings              json.RawMessage `json:"settings"`
	FieldMappings         json.RawMessage `json:"field_mappings"`
	Enabled               bool            `json:"enabled"`
	CredentialsConfigured map[string]bool `json:"credentials_configured"`
	CreatedAt             time.Time       `json:"created_at"`
	UpdatedAt             time.Time       `json:"updated_at"`
}

// UpsertIntegrationConfigInput captures PUT /api/v1/integrations/{provider}.
type UpsertIntegrationConfigInput struct {
	Provider         string
	ExternalTenantID string
	BaseURL          string
	Credentials      map[string]string
	Settings         json.RawMessage
	FieldMappings    json.RawMessage
	Enabled          *bool
}

// ExternalTicketDTO is the API representation of an external_tickets row.
type ExternalTicketDTO struct {
	ID                 uuid.UUID  `json:"id"`
	OrgID              uuid.UUID  `json:"org_id"`
	QuarantineRecordID uuid.UUID  `json:"quarantine_record_id"`
	Provider           string     `json:"provider"`
	ExternalTenantID   string     `json:"external_tenant_id"`
	ExternalKey        string     `json:"external_key"`
	ExternalID         string     `json:"external_id"`
	ExternalURL        string     `json:"external_url"`
	SyncStatus         string     `json:"sync_status"`
	SyncError          string     `json:"sync_error"`
	UsedFallback       bool       `json:"used_fallback"`
	LastSyncedAt       *time.Time `json:"last_synced_at"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// JiraWebhookResult is returned by POST /api/v1/webhooks/jira[/{external_tenant_id}].
type JiraWebhookResult struct {
	Action             string     `json:"action"`
	Reason             string     `json:"reason,omitempty"`
	QuarantineRecordID *uuid.UUID `json:"quarantine_record_id,omitempty"`
	RerunJobID         *uuid.UUID `json:"rerun_job_id,omitempty"`
}

// SlackInteractionResult is returned to Slack as an ephemeral acknowledgement.
type SlackInteractionResult struct {
	ResponseType string `json:"response_type"`
	Text         string `json:"text"`
}

// SetIntegrationCipher attaches the AES-256-GCM cipher used to encrypt/decrypt per-tenant credentials.
func (s *Service) SetIntegrationCipher(c secrets.Cipher) {
	s.jobsMu.Lock()
	s.integrationCipher = c
	s.jobsMu.Unlock()
}

// SetAllowInsecureIntegrationLoopback permits loopback http:// integration base URLs strictly in tests.
func (s *Service) SetAllowInsecureIntegrationLoopback(allow bool) {
	s.jobsMu.Lock()
	s.allowInsecureIntegrationLoopback = allow
	s.jobsMu.Unlock()
}

func (s *Service) getIntegrationCipher() secrets.Cipher {
	s.jobsMu.RLock()
	c := s.integrationCipher
	s.jobsMu.RUnlock()
	if c == nil {
		return secrets.UnconfiguredCipher{}
	}
	return c
}

func (s *Service) allowLoopbackIntegrations() bool {
	s.jobsMu.RLock()
	allow := s.allowInsecureIntegrationLoopback
	s.jobsMu.RUnlock()
	return allow
}

func validIntegrationProvider(p string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case IntegrationProviderSlack:
		return IntegrationProviderSlack, true
	case IntegrationProviderJira:
		return IntegrationProviderJira, true
	case IntegrationProviderGitHub:
		return IntegrationProviderGitHub, true
	default:
		return "", false
	}
}

// GetIntegrationConfig returns sanitized integration metadata (zero plaintext secrets) for the current org.
func (s *Service) GetIntegrationConfig(ctx context.Context, rawProvider string) (IntegrationConfigDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return IntegrationConfigDTO{}, tenant.ErrMissingTenantContext
	}
	provider, valid := validIntegrationProvider(rawProvider)
	if !valid {
		return IntegrationConfigDTO{}, fmt.Errorf("%w: unsupported integration provider %q", ErrValidation, rawProvider)
	}

	var row sqlcdb.IntegrationConfig
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		row, qErr = q.GetIntegrationConfig(ctx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    tc.OrgID,
			Provider: provider,
		})
		return qErr
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return IntegrationConfigDTO{}, ErrNotFound
		}
		return IntegrationConfigDTO{}, err
	}

	return s.toIntegrationConfigDTO(row), nil
}

// UpsertIntegrationConfig validates settings, verifies external tenant ownership against the
// target provider strictly OUTSIDE any database transaction (CWE-862 / Invariant #12 & #23),
// encrypts credentials with AES-256-GCM (<org_id>:<provider> AAD), and persists the verified config.
func (s *Service) UpsertIntegrationConfig(ctx context.Context, in UpsertIntegrationConfigInput) (IntegrationConfigDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return IntegrationConfigDTO{}, tenant.ErrMissingTenantContext
	}
	if err := ValidateApprovalAuthority(tc, "configure organization integration"); err != nil {
		return IntegrationConfigDTO{}, err
	}
	if tc.RepoID != nil {
		return IntegrationConfigDTO{}, fmt.Errorf("%w: org-wide credentials are required to configure integrations", ErrRepoScopeMismatch)
	}

	provider, valid := validIntegrationProvider(in.Provider)
	if !valid {
		return IntegrationConfigDTO{}, fmt.Errorf("%w: unsupported integration provider %q", ErrValidation, in.Provider)
	}

	cipher := s.getIntegrationCipher()
	if !cipher.Configured() {
		return IntegrationConfigDTO{}, ErrEncryptionNotConfigured
	}

	extTenantID := strings.TrimSpace(in.ExternalTenantID)
	if extTenantID == "" {
		return IntegrationConfigDTO{}, fmt.Errorf("%w: external_tenant_id is required", ErrValidation)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	allowLoopback := s.allowLoopbackIntegrations()

	switch provider {
	case IntegrationProviderSlack:
		if err := slack.ValidateAPIBaseURL(baseURL, allowLoopback); err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: %s", ErrValidation, err.Error())
		}
	case IntegrationProviderJira:
		if err := jira.ValidateBaseURL(baseURL, allowLoopback); err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: %s", ErrValidation, err.Error())
		}
	case IntegrationProviderGitHub:
		if baseURL != "" {
			if err := github.ValidateAPIBaseURL(baseURL, allowLoopback); err != nil {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: %s", ErrValidation, err.Error())
			}
		}
	}

	settingsBytes := []byte("{}")
	if len(in.Settings) > 0 && strings.TrimSpace(string(in.Settings)) != "null" {
		if !json.Valid(in.Settings) {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: settings must be valid JSON", ErrValidation)
		}
		settingsBytes = in.Settings
	}
	fieldMappingsBytes := []byte("{}")
	if len(in.FieldMappings) > 0 && strings.TrimSpace(string(in.FieldMappings)) != "null" {
		if !json.Valid(in.FieldMappings) {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: field_mappings must be valid JSON", ErrValidation)
		}
		var fmCheck map[string]any
		if err := json.Unmarshal(in.FieldMappings, &fmCheck); err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: field_mappings must be a JSON object", ErrValidation)
		}
		fieldMappingsBytes = in.FieldMappings
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	// Validate provider-specific settings before hitting DB or external providers.
	switch provider {
	case IntegrationProviderSlack:
		var sCfg SlackSettings
		if err := json.Unmarshal(settingsBytes, &sCfg); err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: invalid slack settings JSON", ErrValidation)
		}
		if strings.TrimSpace(sCfg.DefaultChannel) == "" {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: slack settings.default_channel is required", ErrValidation)
		}
		if strings.TrimSpace(sCfg.AppBaseURL) != "" {
			parsedAppURL, uErr := url.Parse(strings.TrimSpace(sCfg.AppBaseURL))
			if uErr != nil || !strings.EqualFold(parsedAppURL.Scheme, "https") || parsedAppURL.Host == "" || parsedAppURL.User != nil || parsedAppURL.RawQuery != "" || parsedAppURL.Fragment != "" {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: slack settings.app_base_url must be a clean https:// URL without userinfo, query, or fragment", ErrValidation)
			}
		}
	case IntegrationProviderJira:
		var jCfg JiraSettings
		if err := json.Unmarshal(settingsBytes, &jCfg); err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: invalid jira settings JSON", ErrValidation)
		}
		if strings.TrimSpace(jCfg.ProjectKey) == "" {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: jira settings.project_key is required", ErrValidation)
		}
	case IntegrationProviderGitHub:
		var gCfg GitHubWebhookSettings
		if err := json.Unmarshal(settingsBytes, &gCfg); err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: invalid github settings JSON", ErrValidation)
		}
		if err := validateGitHubCheckRunSettings(gCfg); err != nil {
			return IntegrationConfigDTO{}, err
		}
	}

	aad := secrets.CredentialAAD(tc.OrgID.String(), provider)

	// Step 1: Short read transaction to load existing config for safe partial credential merge.
	var existing *sqlcdb.IntegrationConfig
	if err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, gErr := q.GetIntegrationConfig(ctx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    tc.OrgID,
			Provider: provider,
		})
		if gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return nil
			}
			return gErr
		}
		existing = &row
		return nil
	}); err != nil {
		return IntegrationConfigDTO{}, err
	}

	// Security guard (CWE-862 / credential exfiltration prevention): never forward a retained
	// credential to a different base_url or external_tenant_id without explicit re-submission.
	destinationChanged := existing != nil && (existing.BaseUrl != baseURL || existing.ExternalTenantID != extTenantID)

	var (
		slackCreds       SlackCredentials
		jiraCreds        JiraCredentials
		githubCreds      GitHubCredentials
		verifiedTenantID string
	)

	switch provider {
	case IntegrationProviderSlack:
		incomingBot := strings.TrimSpace(in.Credentials["bot_token"])
		incomingSecret := strings.TrimSpace(in.Credentials["signing_secret"])
		if destinationChanged && incomingBot == "" {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: bot_token must be explicitly re-supplied when changing base_url or external_tenant_id", ErrValidation)
		}
		var prev SlackCredentials
		if existing != nil && (incomingBot == "" || incomingSecret == "") {
			dec, dErr := cipher.Decrypt(aad, existing.EncryptedCredentials, existing.KeyVersion)
			if dErr != nil {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: unable to decrypt existing slack credentials for partial update; re-supply full credentials", ErrValidation)
			}
			if err := json.Unmarshal(dec, &prev); err != nil {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: unable to parse existing slack credentials for partial update", ErrValidation)
			}
		}
		slackCreds = SlackCredentials{
			BotToken:      pickSecret(incomingBot, prev.BotToken),
			SigningSecret: pickSecret(incomingSecret, prev.SigningSecret),
		}
		if slackCreds.BotToken == "" || slackCreds.SigningSecret == "" {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: slack credentials require bot_token and signing_secret", ErrValidation)
		}

		// Step 2: Verify Slack bot_token owns the declared workspace OUTSIDE any DB tx (CWE-862).
		client, err := slack.NewClient(slack.ClientConfig{
			BaseURL:               baseURL,
			BotToken:              slackCreds.BotToken,
			AllowInsecureLoopback: allowLoopback,
		})
		if err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: %s", ErrValidation, err.Error())
		}
		authRes, err := client.AuthTest(ctx)
		if err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: slack workspace ownership verification failed", ErrExternalTenantVerificationFailed)
		}
		if !strings.EqualFold(authRes.TeamID, extTenantID) {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: slack bot token belongs to a different workspace than declared external_tenant_id", ErrExternalTenantVerificationFailed)
		}
		verifiedTenantID = authRes.TeamID

	case IntegrationProviderJira:
		incomingEmail, hasEmailKey := in.Credentials["email"]
		incomingToken := strings.TrimSpace(in.Credentials["api_token"])
		incomingWebhookSecret := strings.TrimSpace(in.Credentials["webhook_secret"])
		if destinationChanged && incomingToken == "" {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: api_token must be explicitly re-supplied when changing base_url or external_tenant_id", ErrValidation)
		}
		var prev JiraCredentials
		if existing != nil && (!hasEmailKey || incomingToken == "" || incomingWebhookSecret == "") {
			dec, dErr := cipher.Decrypt(aad, existing.EncryptedCredentials, existing.KeyVersion)
			if dErr != nil {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: unable to decrypt existing jira credentials for partial update; re-supply full credentials", ErrValidation)
			}
			if err := json.Unmarshal(dec, &prev); err != nil {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: unable to parse existing jira credentials for partial update", ErrValidation)
			}
		}
		emailVal := strings.TrimSpace(prev.Email)
		if hasEmailKey {
			// Explicit key presence (including "") allows switching between Basic Auth and Bearer Auth.
			emailVal = strings.TrimSpace(incomingEmail)
		}
		jiraCreds = JiraCredentials{
			Email:         emailVal,
			APIToken:      pickSecret(incomingToken, prev.APIToken),
			WebhookSecret: pickSecret(incomingWebhookSecret, prev.WebhookSecret),
		}
		if jiraCreds.APIToken == "" || jiraCreds.WebhookSecret == "" {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: jira credentials require api_token and webhook_secret", ErrValidation)
		}

		// Step 2: Verify Jira credentials authenticate to base_url & match site cloudId OUTSIDE DB tx (CWE-862).
		client, err := jira.NewClient(jira.ClientConfig{
			BaseURL:               baseURL,
			Email:                 jiraCreds.Email,
			APIToken:              jiraCreds.APIToken,
			AllowInsecureLoopback: allowLoopback,
		})
		if err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: %s", ErrValidation, err.Error())
		}
		vID, err := client.VerifySiteOwnership(ctx, extTenantID)
		if err != nil {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: jira site ownership verification failed", ErrExternalTenantVerificationFailed)
		}
		verifiedTenantID = vID

	case IntegrationProviderGitHub:
		incomingWebhookSecret := strings.TrimSpace(in.Credentials["webhook_secret"])
		if destinationChanged && incomingWebhookSecret == "" {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: webhook_secret must be explicitly re-supplied when changing external_tenant_id", ErrValidation)
		}
		var prev GitHubCredentials
		if existing != nil && incomingWebhookSecret == "" {
			dec, dErr := cipher.Decrypt(aad, existing.EncryptedCredentials, existing.KeyVersion)
			if dErr != nil {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: unable to decrypt existing github credentials for partial update; re-supply webhook_secret", ErrValidation)
			}
			if err := json.Unmarshal(dec, &prev); err != nil {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: unable to parse existing github credentials for partial update", ErrValidation)
			}
		}
		githubCreds = GitHubCredentials{
			WebhookSecret: pickSecret(incomingWebhookSecret, prev.WebhookSecret),
		}
		if githubCreds.WebhookSecret == "" {
			return IntegrationConfigDTO{}, fmt.Errorf("%w: github credentials require webhook_secret", ErrValidation)
		}

		// CWE-862 anti-squatting ownership check: any numeric external_tenant_id (or any GitHub
		// webhook config when installation binding is required) MUST match a verified
		// org_github_installations row owned by tc.OrgID so another org cannot squat an
		// installation ID and hijack /api/v1/webhooks/github routing.
		parsedInstallID, parseErr := strconv.ParseInt(extTenantID, 10, 64)
		requireBoundInstall := parseErr == nil || github.PullRequestClientRequiresInstallationBinding(s.getPullRequestClient())
		if requireBoundInstall {
			if parseErr != nil || parsedInstallID <= 0 {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: github external_tenant_id must be a positive bound github_installation_id", ErrExternalTenantVerificationFailed)
			}
			var owned bool
			if err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
				if _, gErr := q.GetOrgGitHubInstallationByID(ctx, sqlcdb.GetOrgGitHubInstallationByIDParams{
					OrgID:                tc.OrgID,
					GithubInstallationID: parsedInstallID,
				}); gErr != nil {
					if errors.Is(gErr, pgx.ErrNoRows) {
						return nil
					}
					return gErr
				}
				owned = true
				return nil
			}); err != nil {
				return IntegrationConfigDTO{}, err
			}
			if !owned {
				return IntegrationConfigDTO{}, fmt.Errorf("%w: github installation %d is not bound to this organization", ErrExternalTenantVerificationFailed, parsedInstallID)
			}
			verifiedTenantID = strconv.FormatInt(parsedInstallID, 10)
		} else {
			verifiedTenantID = extTenantID
		}
	}

	// Step 3: Short locked write transaction re-verifying concurrent partial updates before persisting.
	var saved sqlcdb.IntegrationConfig
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var lockedExisting *sqlcdb.IntegrationConfig
		if row, gErr := q.GetIntegrationConfigForUpdate(ctx, sqlcdb.GetIntegrationConfigForUpdateParams{
			OrgID:    tc.OrgID,
			Provider: provider,
		}); gErr == nil {
			lockedExisting = &row
		} else if !errors.Is(gErr, pgx.ErrNoRows) {
			return gErr
		}

		// Re-merge unchanged secret fields under lock in case a concurrent update rotated another field.
		// Verify the locked destination (base_url + external_tenant_id) has NOT changed concurrently
		// before retaining any secret from the locked row (prevents pairing secret SY with destination X).
		lockedDestChanged := lockedExisting != nil && (lockedExisting.BaseUrl != baseURL || lockedExisting.ExternalTenantID != verifiedTenantID)
		var plaintextCreds []byte
		switch provider {
		case IntegrationProviderSlack:
			if lockedExisting != nil && existing != nil && !lockedExisting.UpdatedAt.Equal(existing.UpdatedAt) {
				if strings.TrimSpace(in.Credentials["bot_token"]) == "" || strings.TrimSpace(in.Credentials["signing_secret"]) == "" {
					if lockedDestChanged {
						return fmt.Errorf("%w: integration destination changed concurrently; re-supply full slack credentials", ErrValidation)
					}
				}
				if strings.TrimSpace(in.Credentials["signing_secret"]) == "" {
					if dec, dErr := cipher.Decrypt(aad, lockedExisting.EncryptedCredentials, lockedExisting.KeyVersion); dErr == nil {
						var latest SlackCredentials
						if json.Unmarshal(dec, &latest) == nil && latest.SigningSecret != "" {
							slackCreds.SigningSecret = latest.SigningSecret
						}
					}
				}
			}
			var mErr error
			plaintextCreds, mErr = json.Marshal(slackCreds)
			if mErr != nil {
				return mErr
			}
		case IntegrationProviderJira:
			if lockedExisting != nil && existing != nil && !lockedExisting.UpdatedAt.Equal(existing.UpdatedAt) {
				if strings.TrimSpace(in.Credentials["api_token"]) == "" || strings.TrimSpace(in.Credentials["webhook_secret"]) == "" {
					if lockedDestChanged {
						return fmt.Errorf("%w: integration destination changed concurrently; re-supply full jira credentials", ErrValidation)
					}
				}
				if strings.TrimSpace(in.Credentials["webhook_secret"]) == "" {
					if dec, dErr := cipher.Decrypt(aad, lockedExisting.EncryptedCredentials, lockedExisting.KeyVersion); dErr == nil {
						var latest JiraCredentials
						if json.Unmarshal(dec, &latest) == nil && latest.WebhookSecret != "" {
							jiraCreds.WebhookSecret = latest.WebhookSecret
						}
					}
				}
			}
			var mErr error
			plaintextCreds, mErr = json.Marshal(jiraCreds)
			if mErr != nil {
				return mErr
			}
		case IntegrationProviderGitHub:
			if lockedExisting != nil && existing != nil && !lockedExisting.UpdatedAt.Equal(existing.UpdatedAt) {
				if strings.TrimSpace(in.Credentials["webhook_secret"]) == "" {
					if lockedDestChanged {
						return fmt.Errorf("%w: github external_tenant_id or base_url changed concurrently; re-supply webhook_secret", ErrValidation)
					}
					if dec, dErr := cipher.Decrypt(aad, lockedExisting.EncryptedCredentials, lockedExisting.KeyVersion); dErr == nil {
						var latest GitHubCredentials
						if json.Unmarshal(dec, &latest) == nil && latest.WebhookSecret != "" {
							githubCreds.WebhookSecret = latest.WebhookSecret
						}
					}
				}
			}
			var mErr error
			plaintextCreds, mErr = json.Marshal(githubCreds)
			if mErr != nil {
				return mErr
			}
		}

		encrypted, keyVer, encErr := cipher.Encrypt(aad, plaintextCreds)
		if encErr != nil {
			return encErr
		}

		var qErr error
		saved, qErr = q.UpsertIntegrationConfig(ctx, sqlcdb.UpsertIntegrationConfigParams{
			OrgID:                tc.OrgID,
			Provider:             provider,
			ExternalTenantID:     verifiedTenantID,
			BaseUrl:              baseURL,
			EncryptedCredentials: encrypted,
			KeyVersion:           keyVer,
			Settings:             settingsBytes,
			FieldMappings:        fieldMappingsBytes,
			Enabled:              enabled,
		})
		return qErr
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return IntegrationConfigDTO{}, ErrExternalTenantAlreadyBound
		}
		return IntegrationConfigDTO{}, err
	}

	return s.toIntegrationConfigDTO(saved), nil
}

// DeleteIntegrationConfig removes an organization's Slack or Jira integration config.
func (s *Service) DeleteIntegrationConfig(ctx context.Context, rawProvider string) error {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return tenant.ErrMissingTenantContext
	}
	if err := ValidateApprovalAuthority(tc, "delete organization integration"); err != nil {
		return err
	}
	if tc.RepoID != nil {
		return fmt.Errorf("%w: org-wide credentials are required to delete integrations", ErrRepoScopeMismatch)
	}
	provider, valid := validIntegrationProvider(rawProvider)
	if !valid {
		return fmt.Errorf("%w: unsupported integration provider %q", ErrValidation, rawProvider)
	}

	var deleted int64
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		deleted, qErr = q.DeleteIntegrationConfig(ctx, sqlcdb.DeleteIntegrationConfigParams{
			OrgID:    tc.OrgID,
			Provider: provider,
		})
		return qErr
	})
	if err != nil {
		return err
	}
	if deleted == 0 {
		return ErrNotFound
	}
	return nil
}

// ListExternalTicketsByQuarantine lists linked Jira tickets for a quarantine record under RLS.
func (s *Service) ListExternalTicketsByQuarantine(ctx context.Context, recordID uuid.UUID) ([]ExternalTicketDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return nil, ErrRecordScopeMismatch
	}

	var rows []sqlcdb.ExternalTicket
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		meta, mErr := q.GetQuarantineRecordMetaByID(ctx, sqlcdb.GetQuarantineRecordMetaByIDParams{
			OrgID: tc.OrgID,
			ID:    recordID,
		})
		if mErr != nil {
			if errors.Is(mErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return mErr
		}
		if !tc.AllowsRepo(meta.RepoID) {
			return ErrRepoScopeMismatch
		}
		var qErr error
		rows, qErr = q.ListExternalTicketsByRecord(ctx, sqlcdb.ListExternalTicketsByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: recordID,
		})
		return qErr
	})
	if err != nil {
		return nil, err
	}

	out := make([]ExternalTicketDTO, 0, len(rows))
	for _, r := range rows {
		out = append(out, toExternalTicketDTO(r))
	}
	return out, nil
}

// HandleJiraDoneWebhook verifies raw-body HMAC-SHA256 BEFORE parsing JSON (Invariant #19),
// resolves org_id exclusively from the verified Jira integration config, enforces originating
// Jira site identity on external_tickets, deduplicates Done events transactionally beyond
// active Burn-In runs, and converts Jira "Done" transitions into CANDIDATE_RECOVERY +
// transactional BURN_IN verification — NEVER transitioning directly to HEALTHY (Invariant #14).
func (s *Service) HandleJiraDoneWebhook(ctx context.Context, externalTenantID string, signatureHeader string, rawBody []byte) (JiraWebhookResult, error) {
	extID := strings.TrimSpace(externalTenantID)
	if extID == "" {
		return JiraWebhookResult{}, ErrWebhookUnauthorized
	}
	cipher := s.getIntegrationCipher()
	if !cipher.Configured() {
		return JiraWebhookResult{}, ErrEncryptionNotConfigured
	}

	// Step 1: Narrow SECURITY DEFINER webhook-boundary lookup (no payload trusted yet).
	cfgRow, err := sqlcdb.New(s.pool).LookupWebhookIntegrationConfig(ctx, sqlcdb.LookupWebhookIntegrationConfigParams{
		PProvider:         IntegrationProviderJira,
		PExternalTenantID: extID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return JiraWebhookResult{}, ErrWebhookUnauthorized
		}
		return JiraWebhookResult{}, err
	}

	aad := secrets.CredentialAAD(cfgRow.OrgID.String(), IntegrationProviderJira)
	rawCreds, err := cipher.Decrypt(aad, cfgRow.EncryptedCredentials, cfgRow.KeyVersion)
	if err != nil {
		return JiraWebhookResult{}, ErrWebhookUnauthorized
	}
	var creds JiraCredentials
	if err := json.Unmarshal(rawCreds, &creds); err != nil {
		return JiraWebhookResult{}, ErrWebhookUnauthorized
	}

	// Step 2: Verify HMAC-SHA256 against the exact raw body bytes BEFORE JSON unmarshaling (Invariant #19).
	if err := jira.VerifyWebhookSignature(creds.WebhookSecret, signatureHeader, rawBody); err != nil {
		return JiraWebhookResult{}, ErrWebhookUnauthorized
	}

	// Step 3: Now safe to parse verified Jira payload.
	var payload struct {
		WebhookEvent string `json:"webhookEvent"`
		Timestamp    int64  `json:"timestamp"`
		Changelog    struct {
			ID string `json:"id"`
		} `json:"changelog"`
		Issue struct {
			Key    string `json:"key"`
			Fields struct {
				Status struct {
					Name           string `json:"name"`
					StatusCategory struct {
						Key string `json:"key"`
					} `json:"statusCategory"`
				} `json:"status"`
			} `json:"fields"`
		} `json:"issue"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return JiraWebhookResult{}, fmt.Errorf("%w: invalid jira webhook JSON payload", ErrValidation)
	}

	issueKey := strings.TrimSpace(payload.Issue.Key)
	if issueKey == "" {
		return JiraWebhookResult{Action: "ignored", Reason: "missing_issue_key"}, nil
	}

	var jSettings JiraSettings
	_ = json.Unmarshal(cfgRow.Settings, &jSettings)
	if !isJiraDoneStatus(payload.Issue.Fields.Status.Name, payload.Issue.Fields.Status.StatusCategory.Key, jSettings) {
		return JiraWebhookResult{Action: "ignored", Reason: "status_not_done"}, nil
	}

	dedupeKey := buildJiraDoneDedupeKey(issueKey, payload.Changelog.ID, payload.Timestamp, rawBody)

	// Step 4: Enter WithTenantTx using DB-verified cfgRow.OrgID (FORCE ROW LEVEL SECURITY).
	tc := tenant.Context{
		OrgID:     cfgRow.OrgID,
		ActorID:   "jira:webhook",
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	var result JiraWebhookResult
	err = tenant.WithTenantQueries(tenantCtx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		// Enforce originating Jira site identity (external_tenant_id) so a same-key issue
		// on a different Jira site can never match an existing ticket link.
		ticket, tErr := q.GetExternalTicketByKey(tenantCtx, sqlcdb.GetExternalTicketByKeyParams{
			OrgID:            tc.OrgID,
			Provider:         IntegrationProviderJira,
			ExternalTenantID: cfgRow.ExternalTenantID,
			ExternalKey:      issueKey,
		})
		if tErr != nil {
			if errors.Is(tErr, pgx.ErrNoRows) {
				result = JiraWebhookResult{Action: "ignored", Reason: "ticket_not_linked"}
				return nil
			}
			return tErr
		}

		meta, mErr := q.GetQuarantineRecordMetaByID(tenantCtx, sqlcdb.GetQuarantineRecordMetaByIDParams{
			OrgID: tc.OrgID,
			ID:    ticket.QuarantineRecordID,
		})
		if mErr != nil {
			if errors.Is(mErr, pgx.ErrNoRows) {
				result = JiraWebhookResult{Action: "ignored", Reason: "record_not_found"}
				return nil
			}
			return mErr
		}

		// Canonical lock order: test_specs FOR UPDATE -> quarantine_records FOR UPDATE -> external_tickets FOR UPDATE.
		spec, err := q.GetTestSpecByIDForUpdate(tenantCtx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    meta.TestSpecID,
		})
		if err != nil {
			return err
		}
		rec, err := q.GetQuarantineRecordByIDForUpdate(tenantCtx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    ticket.QuarantineRecordID,
		})
		if err != nil {
			return err
		}
		lockedTicket, err := q.GetExternalTicketByRecordForUpdate(tenantCtx, sqlcdb.GetExternalTicketByRecordForUpdateParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
			Provider:           IntegrationProviderJira,
		})
		if err != nil {
			return err
		}
		if lockedTicket.ExternalTenantID != cfgRow.ExternalTenantID || lockedTicket.ExternalKey != issueKey {
			result = JiraWebhookResult{Action: "ignored", Reason: "ticket_not_linked"}
			return nil
		}

		recID := rec.ID
		recState := State(rec.Status)
		if rec.ResolvedAt != nil || recState == StateHealthy || recState == StateRetired || recState == StateProposedUnquarantine {
			result = JiraWebhookResult{
				Action:             "ignored",
				Reason:             "record_already_resolved_or_proposed",
				QuarantineRecordID: &recID,
			}
			return nil
		}

		// Reject out-of-order delayed Done deliveries with a timestamp older than or equal to
		// an already-accepted Done event for this ticket.
		if payload.Timestamp > 0 && lockedTicket.LastDoneEventTs > 0 && payload.Timestamp <= lockedTicket.LastDoneEventTs {
			result = JiraWebhookResult{
				Action:             "ignored",
				Reason:             "superseded_done_event",
				QuarantineRecordID: &recID,
			}
			return nil
		}

		// Transactional event deduplication beyond active Burn-In: if this exact signed Done
		// event was already processed, reject redelivery even if Burn-In later failed and
		// returned the record to QUARANTINED. If the tx rolls back, the event remains retryable.
		inserted, err := q.InsertProcessedWebhookEvent(tenantCtx, sqlcdb.InsertProcessedWebhookEventParams{
			OrgID:              tc.OrgID,
			Provider:           IntegrationProviderJira,
			ExternalTenantID:   cfgRow.ExternalTenantID,
			DedupeKey:          dedupeKey,
			QuarantineRecordID: &recID,
		})
		if err != nil {
			return err
		}
		if inserted == 0 {
			result = JiraWebhookResult{
				Action:             "ignored",
				Reason:             "duplicate_done_event",
				QuarantineRecordID: &recID,
			}
			return nil
		}

		if payload.Timestamp > 0 {
			if err := q.UpdateExternalTicketLastDoneTS(tenantCtx, sqlcdb.UpdateExternalTicketLastDoneTSParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				Provider:           IntegrationProviderJira,
				LastDoneEventTs:    payload.Timestamp,
			}); err != nil {
				return err
			}
		}

		resolvedPolicy, repoRow, err := resolveRepoPolicyWithRepoTx(tenantCtx, q, tc.OrgID, spec.RepoID)
		if err != nil {
			return err
		}

		// Invariant #14: Closing Jira MUST enqueue Burn-In verification — NEVER transition directly to HEALTHY.
		switch recState {
		case StateQuarantined, StateDiagnosing:
			rec, spec, err = transitionRecordSystemTx(tenantCtx, q, tx, s.jobInserter(), tc, rec, spec, StateCandidateRecovery, resolvedPolicy, map[string]any{
				"trigger":    "jira_done_webhook",
				"jira_issue": issueKey,
				"status":     payload.Issue.Fields.Status.Name,
			})
			if err != nil {
				return err
			}
			if recState == StateDiagnosing {
				if err := q.ResolveAllActiveDriftIncidentsByRecord(tenantCtx, sqlcdb.ResolveAllActiveDriftIncidentsByRecordParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					ResolutionAction:   pgtype.Text{},
					ResolutionNotes:    fmt.Sprintf("Jira ticket %s closed; enqueued Burn-In verification", issueKey),
					FixPrUrl:           "",
					ResolvedByActor:    pgtype.Text{String: tc.ActorID, Valid: true},
					ExcludeID:          nil,
				}); err != nil {
					return err
				}
			}
		case StateCandidateRecovery:
			// Already in CANDIDATE_RECOVERY; enqueue BURN_IN if none is active.
		default:
			// PROPOSED_QUARANTINE, DRIFT_DETECTED, or REGRESSION_ESCALATED require human review first.
			evPayload, _ := json.Marshal(map[string]any{
				"quarantine_record_id": rec.ID,
				"jira_issue":           issueKey,
				"current_state":        recState,
				"reason":               "state_ineligible_for_burn_in",
			})
			if _, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       tc.OrgID,
				EventType:   "jira.webhook.done_ignored",
				AggregateID: rec.ID,
				ActorID:     tc.ActorID,
				ActorType:   tc.ActorType,
				Payload:     evPayload,
			}); err != nil {
				return err
			}
			result = JiraWebhookResult{
				Action:             "ignored",
				Reason:             "state_ineligible_for_burn_in",
				QuarantineRecordID: &recID,
			}
			return nil
		}

		if rec.RecoveryCycle > 0 {
			if err := q.CancelStaleActiveBurnInJobs(tenantCtx, sqlcdb.CancelStaleActiveBurnInJobsParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: rec.ID,
				RecoveryCycle:      rec.RecoveryCycle - 1,
			}); err != nil {
				return err
			}
		}

		defaultBranch := strings.TrimSpace(repoRow.DefaultBranch)
		if defaultBranch == "" {
			defaultBranch = "main"
		}
		targetIter := int32(resolvedPolicy.Effective.BurnInRuns)
		if targetIter <= 0 {
			targetIter = 10
		}

		jobRow, err := s.createRerunInTx(tenantCtx, q, tx, tc, createRerunTxParams{
			RepoID:             spec.RepoID,
			QuarantineRecordID: rec.ID,
			TestSpecID:         spec.ID,
			Mode:               RerunModeBurnIn,
			TriggerReason:      "jira_done_webhook",
			Ref:                defaultBranch,
			RecoveryCycle:      rec.RecoveryCycle,
			TargetIterations:   targetIter,
			ResolvedPolicy:     resolvedPolicy,
		})
		if err != nil {
			if errors.Is(err, ErrActiveRerunExists) {
				result = JiraWebhookResult{
					Action:             "burn_in_already_active",
					QuarantineRecordID: &recID,
				}
				return nil
			}
			return err
		}

		jobID := jobRow.ID
		result = JiraWebhookResult{
			Action:             "burn_in_enqueued",
			QuarantineRecordID: &recID,
			RerunJobID:         &jobID,
		}
		return nil
	})
	if err != nil {
		return JiraWebhookResult{}, err
	}
	return result, nil
}

func buildJiraDoneDedupeKey(issueKey, changelogID string, ts int64, rawBody []byte) string {
	if cl := strings.TrimSpace(changelogID); cl != "" {
		return fmt.Sprintf("jira:done:%s:changelog:%s", issueKey, cl)
	}
	if ts > 0 {
		return fmt.Sprintf("jira:done:%s:ts:%d", issueKey, ts)
	}
	sum := sha256.Sum256(rawBody)
	return fmt.Sprintf("jira:done:%s:sha256:%s", issueKey, hex.EncodeToString(sum[:]))
}

// HandleSlackInteractionWebhook verifies Slack's v0 HMAC-SHA256 signature and ±5m timestamp
// replay window against exact raw request bytes BEFORE parsing form/JSON (Invariant #19),
// enforces fail-closed human approval authority (Invariant #15: Slack users only hold
// quarantine:approve when explicitly listed in settings.allowed_approver_user_ids), and
// routes interactive button clicks strictly through the centralized state machine (Invariant #8).
func (s *Service) HandleSlackInteractionWebhook(
	ctx context.Context,
	routeTeamID string,
	globalSigningSecret string,
	timestampHeader string,
	signatureHeader string,
	rawBody []byte,
) (SlackInteractionResult, error) {
	now := time.Now().UTC()
	teamParam := strings.TrimSpace(routeTeamID)
	globalSecret := strings.TrimSpace(globalSigningSecret)

	var (
		cfgRow  sqlcdb.IntegrationConfig
		hasCfg  bool
		queries = sqlcdb.New(s.pool)
	)

	// Step 1: Verify raw-body HMAC-SHA256 BEFORE parsing untrusted form/JSON payload (Invariant #19).
	if teamParam != "" {
		cipher := s.getIntegrationCipher()
		if !cipher.Configured() {
			return SlackInteractionResult{}, ErrEncryptionNotConfigured
		}
		row, err := queries.LookupWebhookIntegrationConfig(ctx, sqlcdb.LookupWebhookIntegrationConfigParams{
			PProvider:         IntegrationProviderSlack,
			PExternalTenantID: teamParam,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return SlackInteractionResult{}, ErrWebhookUnauthorized
			}
			return SlackInteractionResult{}, err
		}
		aad := secrets.CredentialAAD(row.OrgID.String(), IntegrationProviderSlack)
		rawCreds, err := cipher.Decrypt(aad, row.EncryptedCredentials, row.KeyVersion)
		if err != nil {
			return SlackInteractionResult{}, ErrWebhookUnauthorized
		}
		var creds SlackCredentials
		if err := json.Unmarshal(rawCreds, &creds); err != nil {
			return SlackInteractionResult{}, ErrWebhookUnauthorized
		}
		if err := slack.VerifySignature(creds.SigningSecret, timestampHeader, signatureHeader, rawBody, now); err != nil {
			return SlackInteractionResult{}, ErrWebhookUnauthorized
		}
		cfgRow = row
		hasCfg = true
	} else if globalSecret != "" {
		if err := slack.VerifySignature(globalSecret, timestampHeader, signatureHeader, rawBody, now); err != nil {
			return SlackInteractionResult{}, ErrWebhookUnauthorized
		}
	} else {
		// Fail closed: neither per-tenant team_id route nor global signing secret is configured.
		return SlackInteractionResult{}, ErrWebhookUnauthorized
	}

	// Step 2: Now safe to parse verified Slack form-encoded payload.
	values, err := url.ParseQuery(string(rawBody))
	if err != nil {
		return SlackInteractionResult{}, fmt.Errorf("%w: invalid form-encoded slack payload", ErrValidation)
	}
	payloadRaw := strings.TrimSpace(values.Get("payload"))
	if payloadRaw == "" {
		return SlackInteractionResult{}, fmt.Errorf("%w: missing slack payload field", ErrValidation)
	}

	var payload struct {
		Type string `json:"type"`
		Team struct {
			ID string `json:"id"`
		} `json:"team"`
		User struct {
			ID       string `json:"id"`
			Username string `json:"username"`
			IsBot    bool   `json:"is_bot"`
		} `json:"user"`
		Actions []struct {
			ActionID string `json:"action_id"`
			Value    string `json:"value"`
		} `json:"actions"`
	}
	if err := json.Unmarshal([]byte(payloadRaw), &payload); err != nil {
		return SlackInteractionResult{}, fmt.Errorf("%w: invalid slack payload JSON", ErrValidation)
	}
	if payload.Type != "block_actions" || len(payload.Actions) == 0 {
		return SlackInteractionResult{ResponseType: "ephemeral", Text: "Ignored unsupported Slack interaction."}, nil
	}

	payloadTeamID := strings.TrimSpace(payload.Team.ID)
	if payloadTeamID == "" {
		return SlackInteractionResult{}, ErrWebhookUnauthorized
	}

	if hasCfg {
		// Route-bound tenant verification: payload team.id MUST match the verified route team_id.
		if payloadTeamID != teamParam {
			return SlackInteractionResult{}, ErrWebhookUnauthorized
		}
	} else {
		cipher := s.getIntegrationCipher()
		if !cipher.Configured() {
			return SlackInteractionResult{}, ErrEncryptionNotConfigured
		}
		row, err := queries.LookupWebhookIntegrationConfig(ctx, sqlcdb.LookupWebhookIntegrationConfigParams{
			PProvider:         IntegrationProviderSlack,
			PExternalTenantID: payloadTeamID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return SlackInteractionResult{}, ErrWebhookUnauthorized
			}
			return SlackInteractionResult{}, err
		}
		// Defense-in-depth (CWE-287 / CWE-862): global SLACK_SIGNING_SECRET MUST NOT bypass
		// an org's distinct per-tenant Slack App signing_secret.
		aad := secrets.CredentialAAD(row.OrgID.String(), IntegrationProviderSlack)
		rawCreds, err := cipher.Decrypt(aad, row.EncryptedCredentials, row.KeyVersion)
		if err != nil {
			return SlackInteractionResult{}, ErrWebhookUnauthorized
		}
		var creds SlackCredentials
		if err := json.Unmarshal(rawCreds, &creds); err != nil {
			return SlackInteractionResult{}, ErrWebhookUnauthorized
		}
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(creds.SigningSecret)), []byte(globalSecret)) != 1 {
			return SlackInteractionResult{}, ErrWebhookUnauthorized
		}
		cfgRow = row
	}

	// Step 3: Enforce human-only, fail-closed approval authority (Invariant #15).
	slackUserID := strings.TrimSpace(payload.User.ID)
	if payload.User.IsBot || slackUserID == "" {
		return SlackInteractionResult{}, fmt.Errorf("%w: slack bot users cannot execute approval actions", ErrAgentApprovalForbidden)
	}

	var sSettings SlackSettings
	_ = json.Unmarshal(cfgRow.Settings, &sSettings)

	// Fail-closed: grant quarantine:approve ONLY when the org explicitly authorizes this
	// Slack user ID in settings.allowed_approver_user_ids. Omitting or clearing the list
	// closes approval actions instead of granting org-wide approval to all workspace members.
	scopes := []string{
		ScopeQuarantineRead,
		ScopeQuarantinePropose,
	}
	if len(sSettings.AllowedApproverUserIDs) > 0 && containsExactString(sSettings.AllowedApproverUserIDs, slackUserID) {
		scopes = append(scopes, ScopeQuarantineApprove)
	}

	// Step 4: Construct human tenant.Context pinned strictly to DB-resolved cfgRow.OrgID.
	tc := tenant.Context{
		OrgID:     cfgRow.OrgID,
		ActorID:   "slack:" + slackUserID,
		ActorType: tenant.ActorTypeUser,
		Role:      "member",
		Scopes:    scopes,
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	action := payload.Actions[0]
	var actionVal slack.ActionValue
	if err := json.Unmarshal([]byte(action.Value), &actionVal); err != nil {
		return SlackInteractionResult{}, fmt.Errorf("%w: invalid slack action value", ErrValidation)
	}
	recordID, err := uuid.Parse(strings.TrimSpace(actionVal.QuarantineRecordID))
	if err != nil || recordID == uuid.Nil {
		return SlackInteractionResult{}, fmt.Errorf("%w: invalid quarantine_record_id in slack action", ErrValidation)
	}

	// Step 5: Execute strictly through centralized Go domain services & state machine (Invariant #8).
	switch action.ActionID {
	case slack.ActionApproveSoftFail:
		from := StateProposedQuarantine
		to := StateQuarantined
		mode := "soft_fail"
		if _, err := s.TransitionQuarantine(tenantCtx, TransitionQuarantineInput{
			RecordID:          recordID,
			ExpectedFromState: &from,
			TargetState:       &to,
			EnforcementMode:   &mode,
		}); err != nil {
			return SlackInteractionResult{}, err
		}
		return SlackInteractionResult{ResponseType: "ephemeral", Text: "Approved quarantine in soft_fail mode."}, nil

	case slack.ActionApproveSkip:
		from := StateProposedQuarantine
		to := StateQuarantined
		mode := "skip"
		if _, err := s.TransitionQuarantine(tenantCtx, TransitionQuarantineInput{
			RecordID:          recordID,
			ExpectedFromState: &from,
			TargetState:       &to,
			EnforcementMode:   &mode,
		}); err != nil {
			return SlackInteractionResult{}, err
		}
		return SlackInteractionResult{ResponseType: "ephemeral", Text: "Approved quarantine in skip mode."}, nil

	case slack.ActionRejectProposal:
		from := StateProposedQuarantine
		to := StateHealthy
		if _, err := s.TransitionQuarantine(tenantCtx, TransitionQuarantineInput{
			RecordID:          recordID,
			ExpectedFromState: &from,
			TargetState:       &to,
		}); err != nil {
			return SlackInteractionResult{}, err
		}
		return SlackInteractionResult{ResponseType: "ephemeral", Text: "Rejected quarantine proposal; spec returned to HEALTHY."}, nil

	case slack.ActionDriftClaim:
		incidentID, err := uuid.Parse(strings.TrimSpace(actionVal.DriftIncidentID))
		if err != nil || incidentID == uuid.Nil {
			return SlackInteractionResult{}, fmt.Errorf("%w: invalid drift_incident_id in slack action", ErrValidation)
		}
		if _, err := s.ClaimDriftIncident(tenantCtx, recordID, incidentID); err != nil {
			return SlackInteractionResult{}, err
		}
		return SlackInteractionResult{ResponseType: "ephemeral", Text: "Claimed drift diagnosis; record moved to DIAGNOSING."}, nil

	case slack.ActionDriftDispatchAgent:
		if err := ValidateApprovalAuthority(tc, "dispatch agent from Slack"); err != nil {
			return SlackInteractionResult{}, err
		}
		var incidentIDPtr *uuid.UUID
		if rawInc := strings.TrimSpace(actionVal.DriftIncidentID); rawInc != "" {
			parsed, pErr := uuid.Parse(rawInc)
			if pErr != nil || parsed == uuid.Nil {
				return SlackInteractionResult{}, fmt.Errorf("%w: invalid drift_incident_id in slack action", ErrValidation)
			}
			incidentIDPtr = &parsed
		}
		res, err := s.DispatchAgentForQuarantine(tenantCtx, DispatchAgentInput{
			QuarantineRecordID: recordID,
			DriftIncidentID:    incidentIDPtr,
			Reason:             fmt.Sprintf("Dispatched via Slack (%s)", tc.ActorID),
		})
		if err != nil {
			return SlackInteractionResult{}, err
		}
		return SlackInteractionResult{
			ResponseType: "ephemeral",
			Text:         fmt.Sprintf("Dispatched %d signed agent webhook(s) with short-lived single-record token(s).", len(res.Deliveries)),
		}, nil

	case slack.ActionDriftAppendSignature:
		incidentID, err := uuid.Parse(strings.TrimSpace(actionVal.DriftIncidentID))
		if err != nil || incidentID == uuid.Nil {
			return SlackInteractionResult{}, fmt.Errorf("%w: invalid drift_incident_id in slack action", ErrValidation)
		}
		res, err := s.ResolveDriftIncident(tenantCtx, ResolveDriftIncidentInput{
			QuarantineRecordID: recordID,
			IncidentID:         incidentID,
			Action:             DriftActionAppendSignature,
			Notes:              fmt.Sprintf("Appended known flake signature via Slack (%s)", tc.ActorID),
		})
		if err != nil {
			return SlackInteractionResult{}, err
		}
		if res.Incident.QuarantineStatus == StateQuarantined {
			return SlackInteractionResult{ResponseType: "ephemeral", Text: "Appended failure signature and restored quarantine."}, nil
		}
		return SlackInteractionResult{
			ResponseType: "ephemeral",
			Text:         fmt.Sprintf("Appended failure signature; record remains %s while other drift incidents are open.", res.Incident.QuarantineStatus),
		}, nil

	case slack.ActionUnquarantineApprove:
		from := StateProposedUnquarantine
		to := StateHealthy
		if _, err := s.TransitionQuarantine(tenantCtx, TransitionQuarantineInput{
			RecordID:              recordID,
			ExpectedFromState:     &from,
			ExpectedRecoveryCycle: actionVal.RecoveryCycle,
			TargetState:           &to,
		}); err != nil {
			return SlackInteractionResult{}, err
		}
		return SlackInteractionResult{ResponseType: "ephemeral", Text: "Approved unquarantine; spec returned to HEALTHY."}, nil

	case slack.ActionUnquarantineReject:
		from := StateProposedUnquarantine
		to := StateQuarantined
		if _, err := s.TransitionQuarantine(tenantCtx, TransitionQuarantineInput{
			RecordID:              recordID,
			ExpectedFromState:     &from,
			ExpectedRecoveryCycle: actionVal.RecoveryCycle,
			TargetState:           &to,
		}); err != nil {
			return SlackInteractionResult{}, err
		}
		return SlackInteractionResult{ResponseType: "ephemeral", Text: "Rejected unquarantine proposal; spec remains QUARANTINED."}, nil

	case slack.ActionAutonomyRevertUndo:
		if _, err := s.RevertQuarantine(tenantCtx, RevertQuarantineInput{
			RecordID: recordID,
			Reason:   fmt.Sprintf("Reverted automated quarantine via Slack 1-click Undo (%s)", tc.ActorID),
			Surface:  "slack",
		}); err != nil {
			return SlackInteractionResult{}, err
		}
		return SlackInteractionResult{ResponseType: "ephemeral", Text: "Reverted auto-quarantine via 1-click Undo; spec returned to HEALTHY with repropose cooldown active."}, nil

	default:
		return SlackInteractionResult{}, fmt.Errorf("%w: unsupported slack action_id %q", ErrValidation, action.ActionID)
	}
}

func (s *Service) toIntegrationConfigDTO(row sqlcdb.IntegrationConfig) IntegrationConfigDTO {
	settings := json.RawMessage(`{}`)
	if len(row.Settings) > 0 {
		settings = json.RawMessage(row.Settings)
	}
	fieldMappings := json.RawMessage(`{}`)
	if len(row.FieldMappings) > 0 {
		fieldMappings = json.RawMessage(row.FieldMappings)
	}

	credFlags := map[string]bool{}
	cipher := s.getIntegrationCipher()
	if cipher.Configured() {
		aad := secrets.CredentialAAD(row.OrgID.String(), row.Provider)
		if dec, err := cipher.Decrypt(aad, row.EncryptedCredentials, row.KeyVersion); err == nil {
			switch row.Provider {
			case IntegrationProviderSlack:
				var c SlackCredentials
				if json.Unmarshal(dec, &c) == nil {
					credFlags["bot_token"] = strings.TrimSpace(c.BotToken) != ""
					credFlags["signing_secret"] = strings.TrimSpace(c.SigningSecret) != ""
				}
			case IntegrationProviderJira:
				var c JiraCredentials
				if json.Unmarshal(dec, &c) == nil {
					credFlags["email"] = strings.TrimSpace(c.Email) != ""
					credFlags["api_token"] = strings.TrimSpace(c.APIToken) != ""
					credFlags["webhook_secret"] = strings.TrimSpace(c.WebhookSecret) != ""
				}
			case IntegrationProviderGitHub:
				var c GitHubCredentials
				if json.Unmarshal(dec, &c) == nil {
					credFlags["webhook_secret"] = strings.TrimSpace(c.WebhookSecret) != ""
				}
			}
		}
	}

	return IntegrationConfigDTO{
		ID:                    row.ID,
		OrgID:                 row.OrgID,
		Provider:              row.Provider,
		ExternalTenantID:      row.ExternalTenantID,
		BaseURL:               row.BaseUrl,
		Settings:              settings,
		FieldMappings:         fieldMappings,
		Enabled:               row.Enabled,
		CredentialsConfigured: credFlags,
		CreatedAt:             row.CreatedAt,
		UpdatedAt:             row.UpdatedAt,
	}
}

func toExternalTicketDTO(r sqlcdb.ExternalTicket) ExternalTicketDTO {
	return ExternalTicketDTO{
		ID:                 r.ID,
		OrgID:              r.OrgID,
		QuarantineRecordID: r.QuarantineRecordID,
		Provider:           r.Provider,
		ExternalTenantID:   r.ExternalTenantID,
		ExternalKey:        r.ExternalKey,
		ExternalID:         r.ExternalID,
		ExternalURL:        r.ExternalUrl,
		SyncStatus:         r.SyncStatus,
		SyncError:          r.SyncError,
		UsedFallback:       r.UsedFallback,
		LastSyncedAt:       r.LastSyncedAt,
		CreatedAt:          r.CreatedAt,
		UpdatedAt:          r.UpdatedAt,
	}
}

func isJiraDoneStatus(statusName string, categoryKey string, cfg JiraSettings) bool {
	cat := strings.ToLower(strings.TrimSpace(categoryKey))
	categories := cfg.DoneStatusCategories
	if len(categories) == 0 {
		categories = []string{"done"}
	}
	for _, allowed := range categories {
		if cat != "" && strings.EqualFold(cat, strings.TrimSpace(allowed)) {
			return true
		}
	}

	name := strings.TrimSpace(statusName)
	if name == "" {
		return false
	}
	statuses := cfg.DoneStatuses
	if len(statuses) == 0 {
		statuses = []string{"Done", "Closed", "Resolved"}
	}
	for _, allowed := range statuses {
		if strings.EqualFold(name, strings.TrimSpace(allowed)) {
			return true
		}
	}
	return false
}

func pickSecret(incoming, fallback string) string {
	if trimmed := strings.TrimSpace(incoming); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(fallback)
}

func containsExactString(list []string, target string) bool {
	for _, item := range list {
		if strings.TrimSpace(item) == target {
			return true
		}
	}
	return false
}
