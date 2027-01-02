package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"
	"github.com/riverqueue/river"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

const (
	// JobKindDriftClassify runs Stage 2 semantic drift triage asynchronously on Stage 1 misses.
	JobKindDriftClassify = "drift.classify"
)

// DriftClassifyArgs carries tenant-scoped identity for asynchronous Stage 2 drift classification.
// Unique by (org_id, quarantine_record_id, test_run_result_id) so duplicate enqueues collapse cleanly,
// and carries OriginRecoveryCycle so delayed/retried jobs can never cancel a newer recovery cycle's Burn-In.
type DriftClassifyArgs struct {
	OrgID               uuid.UUID `json:"org_id" river:"unique"`
	QuarantineRecordID  uuid.UUID `json:"quarantine_record_id" river:"unique"`
	TestRunResultID     uuid.UUID `json:"test_run_result_id" river:"unique"`
	OriginRecoveryCycle *int32    `json:"origin_recovery_cycle,omitempty"`
}

func (DriftClassifyArgs) Kind() string { return JobKindDriftClassify }

func (DriftClassifyArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
	}
}

// DriftClassifyWorker runs Stage 2 failure-signature similarity triage strictly asynchronously:
//  1. Short WithTenantTx read (FORCE ROW LEVEL SECURITY) + idempotency/Stage-1 short-circuit.
//  2. Outbound Embedder + short WithTenantTx pgvector cosine similarity + outbound DriftJudge
//     strictly outside any open database transaction (Invariant #12).
//  3. Short WithTenantTx write applying either auto-alias (SAME_FAILURE_SIGNATURE >= threshold)
//     or OPEN drift incident + centralized state machine transition to DRIFT_DETECTED.
type DriftClassifyWorker struct {
	river.WorkerDefaults[DriftClassifyArgs]
	pool               *pgxpool.Pool
	svc                *Service
	embedder           drift.Embedder
	judge              drift.DriftJudge
	autoAliasThreshold float64
	logger             *slog.Logger
}

// NewDriftClassifyWorker constructs a DriftClassifyWorker for River registration or
// deterministic in-process execution (e.g., local dev seeding).
func NewDriftClassifyWorker(
	pool *pgxpool.Pool,
	svc *Service,
	embedder drift.Embedder,
	judge drift.DriftJudge,
	logger *slog.Logger,
) *DriftClassifyWorker {
	if embedder == nil {
		embedder = drift.UnconfiguredEmbedder{}
	}
	if judge == nil {
		judge = drift.UnconfiguredDriftJudge{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &DriftClassifyWorker{
		pool:     pool,
		svc:      svc,
		embedder: embedder,
		judge:    judge,
		logger:   logger,
	}
}

func (w *DriftClassifyWorker) Work(ctx context.Context, job *river.Job[DriftClassifyArgs]) error {
	if job.Args.OrgID == uuid.Nil || job.Args.QuarantineRecordID == uuid.Nil || job.Args.TestRunResultID == uuid.Nil {
		return river.JobCancel(errors.New("drift.classify requires non-nil org_id, quarantine_record_id, and test_run_result_id"))
	}

	tc := tenant.Context{
		OrgID:     job.Args.OrgID,
		ActorID:   "river:" + JobKindDriftClassify,
		ActorType: "system",
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	// Step 1: Short tenant-scoped read transaction (FORCE ROW LEVEL SECURITY).
	var (
		resRow            sqlcdb.GetTestRunResultForDriftRow
		recDetail         sqlcdb.GetQuarantineDetailByIDRow
		signatures        []sqlcdb.ListFailureSignaturesForDriftByRecordRow
		alreadyDone       bool
		alreadyKnown      bool
		observedFP        fingerprint.Stage1Fingerprint
		observedHash      string
		readRulesRevision string
		expectedCycle     int32
		readState         State
	)
	err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// Idempotency check: if an incident already exists for trigger_result_id, succeed cleanly.
		if _, err := q.GetDriftIncidentByTriggerResultID(tenantCtx, sqlcdb.GetDriftIncidentByTriggerResultIDParams{
			OrgID:           job.Args.OrgID,
			TriggerResultID: job.Args.TestRunResultID,
		}); err == nil {
			alreadyDone = true
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		var err error
		resRow, err = q.GetTestRunResultForDrift(tenantCtx, sqlcdb.GetTestRunResultForDriftParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.TestRunResultID,
		})
		if err != nil {
			return err
		}

		recDetail, err = q.GetQuarantineDetailByID(tenantCtx, sqlcdb.GetQuarantineDetailByIDParams{
			OrgID: job.Args.OrgID,
			ID:    job.Args.QuarantineRecordID,
		})
		if err != nil {
			return err
		}

		// Fail closed if result and quarantine record do not belong to the same repository and spec
		// (allowing Playwright wildcard variant="*" records to match concrete browser variants).
		specMatches := resRow.TestSpecID == recDetail.TestSpecID ||
			(strings.TrimSpace(recDetail.VariantKey) == "*" &&
				resRow.ResultSuite == recDetail.Suite &&
				resRow.ResultFilePath == recDetail.FilePath &&
				resRow.ResultCanonicalName == recDetail.CanonicalName)
		if resRow.RepoID != recDetail.RepoID || !specMatches {
			return pgx.ErrNoRows
		}

		// If the quarantine record is already resolved or escalated to a regression, skip Stage 2.
		if recDetail.ResolvedAt != nil || State(recDetail.Status) == StateRegressionEscalated {
			alreadyDone = true
			return nil
		}

		// Shadow Mode guard: never invoke external LLMs or mutate live drift state when shadow_mode=true.
		readPolicy, _, pErr := resolveSpecPolicyWithRepoTx(tenantCtx, q, job.Args.OrgID, recDetail.RepoID, &policy.SpecMatchContext{
			FilePath: recDetail.FilePath,
			Suite:    recDetail.Suite,
			Variant:  recDetail.VariantKey,
		})
		if pErr != nil {
			return pErr
		}
		if readPolicy.Effective.ShadowMode {
			alreadyDone = true
			return nil
		}

		// Recovery-cycle boundary check (Invariant #24): if a newer recovery cycle has already
		// started since this failure was ingested, discard this stale classification cleanly.
		expectedCycle = recDetail.RecoveryCycle
		if job.Args.OriginRecoveryCycle != nil {
			expectedCycle = *job.Args.OriginRecoveryCycle
			if recDetail.RecoveryCycle != expectedCycle {
				alreadyDone = true
				return nil
			}
		}
		readState = State(recDetail.Status)

		compiledFP, _ := fingerprint.CompileStage1Options(readPolicy.Effective.FingerprintOptions())
		readRulesRevision = compiledFP.Revision()
		rawFailInput := fingerprint.FailureInput{
			ErrorType:     resRow.ErrorType,
			ErrorMessage:  resRow.ErrorMessage,
			StackTrace:    resRow.StackTrace,
			FailedLocator: resRow.FailedLocator,
		}
		observedFP = fingerprint.ComputeStage1WithCompiled(rawFailInput, compiledFP)
		// Always pair observedHash with observedFP under active rules when raw failure signal exists
		// so rule updates between ingest and classification never corrupt observed_hash vs normalized_message.
		observedHash = observedFP.StructuralHash
		if !hasFailureSignal(rawFailInput) && resRow.StructuralHash.Valid && strings.TrimSpace(resRow.StructuralHash.String) != "" {
			observedHash = strings.TrimSpace(resRow.StructuralHash.String)
		}

		// Short-circuit before calling external LLM/embedder if a concurrent worker, human, or
		// transactional signature migration already made this failure known under active rules.
		matched, err := hasMatchingFailureSignatureTx(tenantCtx, q, job.Args.OrgID, recDetail.ID, rawFailInput, observedHash, compiledFP)
		if err != nil {
			return err
		}
		if matched {
			alreadyKnown = true
			alreadyDone = true
			return nil
		}

		// Deduplicate active drift incidents by (quarantine_record_id, observed_hash) so repeated
		// CI failures with the exact same unrecognized signature do not amplify LLM cost or
		// create duplicate OPEN Workbench incidents before human triage.
		activeHashExists, err := q.HasActiveDriftIncidentForHash(tenantCtx, sqlcdb.HasActiveDriftIncidentForHashParams{
			OrgID:              job.Args.OrgID,
			QuarantineRecordID: recDetail.ID,
			ObservedHash:       observedHash,
		})
		if err != nil {
			return err
		}
		if activeHashExists {
			alreadyDone = true
			return nil
		}

		signatures, err = q.ListFailureSignaturesForDriftByRecord(tenantCtx, sqlcdb.ListFailureSignaturesForDriftByRecordParams{
			OrgID:              job.Args.OrgID,
			QuarantineRecordID: recDetail.ID,
		})
		return err
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Fail closed under RLS: record or result not visible in job.Args.OrgID.
			return river.JobCancel(fmt.Errorf("drift context not found in org %s (record=%s result=%s)",
				job.Args.OrgID, job.Args.QuarantineRecordID, job.Args.TestRunResultID))
		}
		return err
	}
	if alreadyDone {
		if alreadyKnown && readState == StateDriftDetected {
			return w.reconcileAlreadyKnownDriftState(tenantCtx, tc, recDetail.ID, recDetail.TestSpecID, expectedCycle, observedHash)
		}
		return nil
	}

	// Pre-call AI budget & 5xx circuit breaker check (only when an external provider is configured;
	// never blocks CI ingestion — degrades cleanly to UNCERTAIN).
	judge := w.judge
	if judge == nil {
		judge = drift.UnconfiguredDriftJudge{}
	}
	judgeConfigured := strings.TrimSpace(judge.Model()) != "" && strings.TrimSpace(judge.Model()) != "unconfigured"
	embedderAvailable := w.embedder != nil && strings.TrimSpace(w.embedder.Model()) != ""

	var (
		llmCircuitBroken bool
		llmCircuitReason string
		repoIDForTel     = recDetail.RepoID
		recordIDForTel   = recDetail.ID
	)
	isShadowModeNow := func() bool {
		var shadow bool
		if sErr := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			p, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, job.Args.OrgID, recDetail.RepoID, &policy.SpecMatchContext{
				FilePath: recDetail.FilePath,
				Suite:    recDetail.Suite,
				Variant:  recDetail.VariantKey,
			})
			if err != nil {
				return err
			}
			shadow = p.Effective.ShadowMode
			return nil
		}); sErr != nil {
			return false
		}
		return shadow
	}

	checkBudgetBeforeCall := func() bool {
		if llmCircuitBroken {
			return false
		}
		if w.svc == nil {
			return true
		}
		cbRes, cbErr := w.svc.CheckLLMBudgetAndCircuitBreaker(tenantCtx, &repoIDForTel)
		if cbErr != nil {
			if w.logger != nil {
				w.logger.Warn("AI budget circuit-breaker check failed", "org_id", job.Args.OrgID, "error", cbErr)
			}
			return true
		}
		if !cbRes.Allowed {
			llmCircuitBroken = true
			llmCircuitReason = cbRes.Reason
			return false
		}
		return true
	}
	if embedderAvailable || judgeConfigured {
		_ = checkBudgetBeforeCall()
	}

	// Step 2a: Optional outbound embeddings strictly outside any DB transaction (Invariant #12).
	var (
		obsEmbedding       []float32
		embeddingModel     string
		simBySigID         = make(map[uuid.UUID]float64)
		closestSigID       *uuid.UUID
		closestSim         *float64
		embedderConfigured = !llmCircuitBroken && embedderAvailable
	)

	if embedderConfigured {
		embModel := strings.TrimSpace(w.embedder.Model())
		type backfilledEmb struct {
			sigID uuid.UUID
			vec   []float32
		}
		var newlyEmbedded []backfilledEmb
		embedFailedNonRetryable := false

		for _, sig := range signatures {
			if sig.HasEmbedding && sig.EmbeddingModel.Valid && sig.EmbeddingModel.String == embModel {
				continue
			}
			var stackAnchor []string
			if len(sig.StackAnchor) > 0 {
				_ = json.Unmarshal(sig.StackAnchor, &stackAnchor)
			}
			text := drift.RenderSignatureEmbeddingText(sig.ErrorType, sig.NormalizedMessage, sig.FailedLocator, stackAnchor)
			if text == "" {
				continue
			}
			if isShadowModeNow() {
				return nil
			}
			if !checkBudgetBeforeCall() {
				embedFailedNonRetryable = true
				break
			}
			embStart := time.Now()
			vec, embErr := w.embedder.Embed(ctx, text)
			embLatMs := int(time.Since(embStart).Milliseconds())
			if w.svc != nil && !errors.Is(embErr, drift.ErrNotConfigured) {
				errCode := ""
				httpStatus := 200
				if embErr != nil {
					errCode = "embed_network_error"
					httpStatus = 0
					var ce *drift.ClassifyError
					if errors.As(embErr, &ce) && ce.StatusCode > 0 {
						httpStatus = ce.StatusCode
						errCode = fmt.Sprintf("http_%d", ce.StatusCode)
					}
				}
				estToks := telemetry.EstimateTextTokens(len(text))
				_ = w.svc.RecordLLMUsageEvent(tenantCtx, RecordLLMUsageInput{
					RepoID:             &repoIDForTel,
					QuarantineRecordID: &recordIDForTel,
					Provider:           "gemini",
					Model:              embModel,
					Operation:          "drift_embed",
					InputTokens:        estToks,
					TotalTokens:        estToks,
					LatencyMs:          embLatMs,
					HTTPStatus:         httpStatus,
					RetryAttempt:       job.Attempt,
					ErrorCode:          errCode,
				})
			}
			if embErr != nil {
				if errors.Is(embErr, drift.ErrNotConfigured) {
					embedFailedNonRetryable = true
					break
				}
				if drift.IsRetryable(embErr) && job.Attempt < job.MaxAttempts {
					return embErr
				}
				if w.logger != nil {
					logSanitizedProviderError(w.logger, "baseline embedding unavailable; proceeding without vectors",
						job.Args.OrgID, recDetail.ID, embErr, job.Attempt, job.MaxAttempts)
				}
				embedFailedNonRetryable = true
				break
			}
			if len(vec) == drift.EmbeddingDimensions {
				newlyEmbedded = append(newlyEmbedded, backfilledEmb{sigID: sig.ID, vec: vec})
			}
		}

		if !embedFailedNonRetryable {
			obsText := drift.RenderSignatureEmbeddingText(
				observedFP.ErrorType,
				observedFP.NormalizedMessage,
				observedFP.FailedLocator,
				observedFP.StackAnchor,
			)
			if obsText != "" && !isShadowModeNow() && checkBudgetBeforeCall() {
				embStart := time.Now()
				vec, embErr := w.embedder.Embed(ctx, obsText)
				embLatMs := int(time.Since(embStart).Milliseconds())
				if w.svc != nil && !errors.Is(embErr, drift.ErrNotConfigured) {
					errCode := ""
					httpStatus := 200
					if embErr != nil {
						errCode = "embed_network_error"
						httpStatus = 0
						var ce *drift.ClassifyError
						if errors.As(embErr, &ce) && ce.StatusCode > 0 {
							httpStatus = ce.StatusCode
							errCode = fmt.Sprintf("http_%d", ce.StatusCode)
						}
					}
					estToks := telemetry.EstimateTextTokens(len(obsText))
					_ = w.svc.RecordLLMUsageEvent(tenantCtx, RecordLLMUsageInput{
						RepoID:             &repoIDForTel,
						QuarantineRecordID: &recordIDForTel,
						Provider:           "gemini",
						Model:              embModel,
						Operation:          "drift_embed",
						InputTokens:        estToks,
						TotalTokens:        estToks,
						LatencyMs:          embLatMs,
						HTTPStatus:         httpStatus,
						RetryAttempt:       job.Attempt,
						ErrorCode:          errCode,
					})
				}
				if embErr != nil {
					if !errors.Is(embErr, drift.ErrNotConfigured) {
						if drift.IsRetryable(embErr) && job.Attempt < job.MaxAttempts {
							return embErr
						}
						if w.logger != nil {
							logSanitizedProviderError(w.logger, "observed embedding unavailable; proceeding without vectors",
								job.Args.OrgID, recDetail.ID, embErr, job.Attempt, job.MaxAttempts)
						}
					}
				} else if len(vec) == drift.EmbeddingDimensions {
					obsEmbedding = vec
					embeddingModel = embModel
				}
			}
		}

		// Step 2b: Short tenant-scoped tx to persist backfilled baseline embeddings and run
		// real PostgreSQL pgvector cosine similarity (<=>) under FORCE ROW LEVEL SECURITY.
		if len(newlyEmbedded) > 0 || len(obsEmbedding) == drift.EmbeddingDimensions {
			var abortedByShadow bool
			if err := tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
				if p, _, pErr := resolveSpecPolicyWithRepoTx(tenantCtx, q, job.Args.OrgID, recDetail.RepoID, &policy.SpecMatchContext{
					FilePath: recDetail.FilePath,
					Suite:    recDetail.Suite,
					Variant:  recDetail.VariantKey,
				}); pErr != nil {
					return pErr
				} else if p.Effective.ShadowMode {
					abortedByShadow = true
					return nil
				}
				for _, item := range newlyEmbedded {
					if err := q.UpdateFailureSignatureEmbedding(tenantCtx, sqlcdb.UpdateFailureSignatureEmbeddingParams{
						OrgID:          job.Args.OrgID,
						ID:             item.sigID,
						Embedding1536:  pgvector.NewVector(item.vec),
						EmbeddingModel: pgtype.Text{String: embModel, Valid: true},
					}); err != nil {
						return err
					}
				}
				if len(obsEmbedding) == drift.EmbeddingDimensions {
					matches, err := q.FindSimilarFailureSignatures(tenantCtx, sqlcdb.FindSimilarFailureSignaturesParams{
						OrgID:              job.Args.OrgID,
						QuarantineRecordID: recDetail.ID,
						Embedding1536:      pgvector.NewVector(obsEmbedding),
						EmbeddingModel:     pgtype.Text{String: embModel, Valid: true},
						Limit:              5,
					})
					if err != nil {
						return err
					}
					for idx, m := range matches {
						sim := clampSimilarity(m.CosineSimilarity)
						simBySigID[m.ID] = sim
						if idx == 0 {
							idCopy := m.ID
							simCopy := sim
							closestSigID = &idCopy
							closestSim = &simCopy
						}
					}
				}
				return nil
			}); err != nil {
				return err
			}
			if abortedByShadow {
				return nil
			}
		}
	}

	// Build bounded DriftInput for Stage 2 judge.
	baselineSnaps := make([]drift.SignatureSnapshot, 0, len(signatures))
	for _, sig := range signatures {
		var stackAnchor []string
		if len(sig.StackAnchor) > 0 {
			_ = json.Unmarshal(sig.StackAnchor, &stackAnchor)
		}
		var simPtr *float64
		if sim, ok := simBySigID[sig.ID]; ok {
			v := sim
			simPtr = &v
		}
		baselineSnaps = append(baselineSnaps, drift.SignatureSnapshot{
			ID:                sig.ID.String(),
			StructuralHash:    sig.StructuralHash,
			ErrorType:         sig.ErrorType,
			NormalizedMessage: sig.NormalizedMessage,
			StackAnchor:       stackAnchor,
			FailedLocator:     sig.FailedLocator,
			IsPrimary:         sig.IsPrimary,
			CosineSimilarity:  simPtr,
		})
	}
	if closestSigID == nil && len(signatures) > 0 {
		idCopy := signatures[0].ID
		closestSigID = &idCopy
	}

	driftInput := drift.DriftInput{
		SpecCanonicalName:  recDetail.CanonicalName,
		FilePath:           recDetail.FilePath,
		VariantKey:         recDetail.VariantKey,
		QuarantineReason:   recDetail.ReasonSummary,
		BaselineSignatures: baselineSnaps,
		ObservedFailure: drift.ObservedFailureSnapshot{
			StructuralHash:    observedHash,
			ErrorType:         observedFP.ErrorType,
			NormalizedMessage: observedFP.NormalizedMessage,
			StackAnchor:       observedFP.StackAnchor,
			FailedLocator:     observedFP.FailedLocator,
		},
		ClosestSimilarity: closestSim,
	}

	// Step 2c: Outbound Stage 2 DriftJudge strictly outside any DB transaction (Invariant #12).
	// Recheck shadow mode and budget immediately before invoking judge in case policy changed mid-flight.
	if isShadowModeNow() {
		return nil
	}
	if judgeConfigured {
		_ = checkBudgetBeforeCall()
	}
	var (
		verdict                drift.JudgeVerdict
		judgeErr               error
		cancelAfterPersist     error
		driftJudgeUsageEventID *uuid.UUID
	)
	if llmCircuitBroken && judgeConfigured {
		verdict = drift.JudgeVerdict{
			Verdict:     drift.VerdictUncertain,
			Confidence:  0.0,
			DiffSummary: fmt.Sprintf("Stage 2 LLM judge circuit-broken (%s); flagged for deterministic human Workbench review.", llmCircuitReason),
			Model:       "circuit_breaker",
		}
		if w.svc != nil {
			if telErr := w.svc.RecordLLMUsageEvent(tenantCtx, RecordLLMUsageInput{
				RepoID:             &repoIDForTel,
				QuarantineRecordID: &recordIDForTel,
				Provider:           "circuit_breaker",
				Model:              judge.Model(),
				Operation:          "drift_judge",
				RetryAttempt:       job.Attempt,
				OutcomeVerdict:     string(drift.VerdictUncertain),
				ErrorCode:          llmCircuitReason,
				CircuitBroken:      true,
			}); telErr != nil && w.logger != nil {
				w.logger.Warn("failed to record circuit-broken drift judge telemetry", "org_id", job.Args.OrgID, "error", telErr)
			}
		}
	} else {
		judgeStart := time.Now()
		verdict, judgeErr = judge.Classify(ctx, driftInput)
		judgeLatMs := int(time.Since(judgeStart).Milliseconds())

		if w.svc != nil && judgeConfigured {
			if judgeErr != nil {
				var ce *drift.ClassifyError
				httpStatus := 0
				errCode := "judge_network_error"
				var errUsage telemetry.LLMUsage
				if errors.As(judgeErr, &ce) {
					httpStatus = ce.StatusCode
					errUsage = ce.Usage
					if ce.StatusCode == 200 {
						errCode = "judge_parse_error"
					} else if ce.StatusCode > 0 {
						errCode = fmt.Sprintf("http_%d", ce.StatusCode)
					}
				}
				latMs := judgeLatMs
				if errUsage.LatencyMs > 0 {
					latMs = errUsage.LatencyMs
				}
				_ = w.svc.RecordLLMUsageEvent(tenantCtx, RecordLLMUsageInput{
					RepoID:                 &repoIDForTel,
					QuarantineRecordID:     &recordIDForTel,
					Provider:               "gemini",
					Model:                  judge.Model(),
					PromptVersion:          errUsage.PromptVersion,
					Operation:              "drift_judge",
					InputTokens:            errUsage.InputTokens,
					CachedInputTokens:      errUsage.CachedInputTokens,
					OutputTokens:           errUsage.OutputTokens,
					ThinkingTokens:         errUsage.ThinkingTokens,
					TotalTokens:            errUsage.TotalTokens,
					LatencyMs:              latMs,
					HTTPStatus:             httpStatus,
					RetryAttempt:           job.Attempt,
					EstimatedCostUSDMicros: errUsage.EstimatedCostUSDMicros,
					ErrorCode:              errCode,
				})
			} else {
				u := verdict.Usage
				if strings.TrimSpace(u.Provider) == "" {
					u.Provider = "gemini"
				}
				if strings.TrimSpace(u.Model) == "" {
					u.Model = verdict.Model
					if strings.TrimSpace(u.Model) == "" {
						u.Model = judge.Model()
					}
				}
				if u.LatencyMs <= 0 {
					u.LatencyMs = judgeLatMs
				}
				if u.HTTPStatus <= 0 {
					u.HTTPStatus = 200
				}
				confCopy := verdict.Confidence
				if evID, telErr := w.svc.RecordLLMUsageEventReturningID(tenantCtx, RecordLLMUsageInput{
					RepoID:                 &repoIDForTel,
					QuarantineRecordID:     &recordIDForTel,
					Provider:               u.Provider,
					Model:                  u.Model,
					PromptVersion:          u.PromptVersion,
					Operation:              "drift_judge",
					InputTokens:            u.InputTokens,
					CachedInputTokens:      u.CachedInputTokens,
					OutputTokens:           u.OutputTokens,
					ThinkingTokens:         u.ThinkingTokens,
					TotalTokens:            u.TotalTokens,
					LatencyMs:              u.LatencyMs,
					HTTPStatus:             u.HTTPStatus,
					RetryAttempt:           job.Attempt,
					EstimatedCostUSDMicros: u.EstimatedCostUSDMicros,
					OutcomeVerdict:         string(verdict.Verdict),
					Confidence:             &confCopy,
				}); telErr == nil && evID != uuid.Nil {
					driftJudgeUsageEventID = &evID
				}
			}
		}
	}
	if judgeErr != nil {
		isRetryable := drift.IsRetryable(judgeErr)
		if isRetryable && job.Attempt < job.MaxAttempts {
			return judgeErr
		}
		// Log ONLY sanitized error metadata server-side (never raw upstream HTTP bodies that
		// could echo tenant failure evidence into operational logs).
		if w.logger != nil {
			logSanitizedProviderError(w.logger, "Stage 2 drift judge failed; persisting UNCERTAIN incident for human review",
				job.Args.OrgID, recDetail.ID, judgeErr, job.Attempt, job.MaxAttempts)
		}
		var ce *drift.ClassifyError
		statusCode := 0
		if errors.As(judgeErr, &ce) {
			statusCode = ce.StatusCode
		}
		var sanitized string
		switch {
		case isRetryable && statusCode > 0:
			sanitized = fmt.Sprintf("Stage 2 drift judge remained unavailable after %d attempts (HTTP %d); flagged for human review.", job.Attempt, statusCode)
		case isRetryable:
			sanitized = fmt.Sprintf("Stage 2 drift judge remained unavailable after %d attempts; flagged for human review.", job.Attempt)
		case statusCode > 0:
			sanitized = fmt.Sprintf("Stage 2 drift judge encountered a non-retryable provider error (HTTP %d); flagged for human review.", statusCode)
		default:
			sanitized = "Stage 2 drift judge encountered a non-retryable provider error; flagged for human review."
		}
		// Fail safe into an UNCERTAIN incident for human Workbench triage rather than silently
		// dropping drift on non-retryable errors OR exhausted retry budgets; persist BEFORE JobCancel (Invariant #24).
		verdict = drift.JudgeVerdict{
			Verdict:     drift.VerdictUncertain,
			Confidence:  0.0,
			DiffSummary: sanitized,
			Model:       judge.Model(),
		}
		if !isRetryable {
			cancelAfterPersist = judgeErr
		}
	}
	if !drift.ValidVerdict(verdict.Verdict) {
		verdict.Verdict = drift.VerdictUncertain
	}
	if verdict.Confidence < 0 {
		verdict.Confidence = 0
	}
	if verdict.Confidence > 1 {
		verdict.Confidence = 1
	}
	if strings.TrimSpace(verdict.Model) == "" {
		verdict.Model = judge.Model()
	}

	threshold := w.autoAliasThreshold
	if threshold <= 0 || threshold > 1 {
		threshold = drift.DefaultAutoAliasConfidence
	}
	// Fail-closed similarity floor: when an embedder is configured and baseline signatures exist,
	// require actual pgvector cosine similarity evidence >= 0.70 before auto-aliasing.
	simRequired := embedderConfigured && len(signatures) > 0
	simMeetsFloor := (!simRequired && closestSim == nil) || (closestSim != nil && *closestSim >= drift.DefaultAutoAliasMinSimilarity)
	autoAlias := verdict.Verdict == drift.VerdictSameFailureSignature && verdict.Confidence >= threshold && simMeetsFloor
	if verdict.Verdict == drift.VerdictSameFailureSignature && verdict.Confidence >= threshold && !simMeetsFloor {
		if closestSim == nil {
			verdict.DiffSummary = truncateError(
				fmt.Sprintf("%s [Auto-alias withheld: required pgvector similarity evidence was unavailable; flagged for human Workbench review.]",
					verdict.DiffSummary),
				2000,
			)
		} else {
			verdict.DiffSummary = truncateError(
				fmt.Sprintf("%s [Auto-alias withheld: pgvector cosine similarity %.2f is below minimum floor %.2f; flagged for human Workbench review.]",
					verdict.DiffSummary, *closestSim, drift.DefaultAutoAliasMinSimilarity),
				2000,
			)
		}
	}

	// Step 3: Short tenant-scoped write transaction enforcing canonical lock order,
	// centralized state machine transitions, and DB-backed idempotency.
	err = tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		// Canonical lock order: test_specs FOR UPDATE -> quarantine_records FOR UPDATE.
		spec, err := q.GetTestSpecByIDForUpdate(tenantCtx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: job.Args.OrgID,
			ID:    recDetail.TestSpecID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		rec, err := q.GetQuarantineRecordByIDForUpdate(tenantCtx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
			OrgID: job.Args.OrgID,
			ID:    recDetail.ID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if rec.ResolvedAt != nil || State(rec.Status) == StateRegressionEscalated {
			return nil
		}

		// Recovery-cycle boundary guard (Invariant #24): if a newer recovery cycle (e.g. fix PR
		// linked or passive recovery started) began after this failure was ingested/read, reject
		// this stale write so pre-fix evidence can NEVER cancel a newer Burn-In or re-open drift.
		if rec.RecoveryCycle != expectedCycle {
			return nil
		}
		if readState != StateCandidateRecovery && State(rec.Status) == StateCandidateRecovery {
			return nil
		}

		// Re-check idempotency after acquiring locks.
		if _, err := q.GetDriftIncidentByTriggerResultID(tenantCtx, sqlcdb.GetDriftIncidentByTriggerResultIDParams{
			OrgID:           job.Args.OrgID,
			TriggerResultID: job.Args.TestRunResultID,
		}); err == nil {
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		resolvedPolicy, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, job.Args.OrgID, spec.RepoID, &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		})
		if err != nil {
			return err
		}
		if resolvedPolicy.Effective.ShadowMode {
			return nil
		}

		// Re-check whether fingerprint rules changed while the judge ran. If rules changed and the
		// signature is now known, reconcile DRIFT_DETECTED -> QUARANTINED cleanly; if still unknown
		// and the normalized fingerprint changed, return a retryable error so River restarts Stage 2
		// with consistent embeddings/similarity evidence under the new rules.
		lockedCompiledFP, _ := fingerprint.CompileStage1Options(resolvedPolicy.Effective.FingerprintOptions())
		lockedRawInput := fingerprint.FailureInput{
			ErrorType:     resRow.ErrorType,
			ErrorMessage:  resRow.ErrorMessage,
			StackTrace:    resRow.StackTrace,
			FailedLocator: resRow.FailedLocator,
		}
		rulesChangedHash := false
		if lockedCompiledFP.Revision() != readRulesRevision && hasFailureSignal(lockedRawInput) {
			nextFP := fingerprint.ComputeStage1WithCompiled(lockedRawInput, lockedCompiledFP)
			if nextFP.StructuralHash != observedHash || nextFP.NormalizedMessage != observedFP.NormalizedMessage {
				rulesChangedHash = true
			}
			observedFP = nextFP
			observedHash = nextFP.StructuralHash
		}
		matched, err := hasMatchingFailureSignatureTx(tenantCtx, q, job.Args.OrgID, rec.ID, lockedRawInput, observedHash, lockedCompiledFP)
		if err != nil {
			return err
		}
		if matched {
			if State(rec.Status) == StateDriftDetected {
				remaining, rErr := q.CountActiveDriftIncidentsByRecord(tenantCtx, sqlcdb.CountActiveDriftIncidentsByRecordParams{
					OrgID:              job.Args.OrgID,
					QuarantineRecordID: rec.ID,
				})
				if rErr != nil {
					return rErr
				}
				if remaining == 0 {
					var jobs JobInserter
					if w.svc != nil {
						jobs = w.svc.jobInserter()
					}
					rec, spec, err = transitionRecordSystemTx(tenantCtx, q, tx, jobs, tc, rec, spec, StateDiagnosing, resolvedPolicy, map[string]any{
						"observed_hash": observedHash,
						"trigger":       "stage2_known_signature_recovery",
					})
					if err != nil {
						return err
					}
					_, _, err = transitionRecordSystemTx(tenantCtx, q, tx, jobs, tc, rec, spec, StateQuarantined, resolvedPolicy, map[string]any{
						"observed_hash": observedHash,
						"trigger":       "stage2_known_signature_recovery",
					})
					return err
				}
			}
			return nil
		}
		if rulesChangedHash {
			return errors.New("fingerprint rules changed during Stage 2 classification; retrying under updated rules")
		}

		// Re-check active hash deduplication under lock so concurrent workers never create
		// duplicate OPEN incidents for the same observed_hash.
		if !autoAlias {
			activeHashExists, err := q.HasActiveDriftIncidentForHash(tenantCtx, sqlcdb.HasActiveDriftIncidentForHashParams{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: rec.ID,
				ObservedHash:       observedHash,
			})
			if err != nil {
				return err
			}
			if activeHashExists {
				return nil
			}
		}

		stackAnchorBytes, err := json.Marshal(nonNilStringSlice(observedFP.StackAnchor))
		if err != nil {
			return err
		}

		var simParam pgtype.Float8
		if closestSim != nil {
			simParam = pgtype.Float8{Float64: clampSimilarity(*closestSim), Valid: true}
		}
		var embModelParam pgtype.Text
		if embeddingModel != "" {
			embModelParam = pgtype.Text{String: embeddingModel, Valid: true}
		}

		now := time.Now().UTC()
		diagStatus := string(DriftStatusOpen)
		var resAction, resBy pgtype.Text
		var resolvedAt *time.Time
		if autoAlias {
			diagStatus = string(DriftStatusAutoAliased)
			resAction = pgtype.Text{String: string(DriftActionAutoAliased), Valid: true}
			resBy = pgtype.Text{String: tc.ActorID, Valid: true}
			resolvedAt = &now
		}

		// Savepoint-wrapped insert so a concurrent 23505 on (org_id, trigger_result_id)
		// never aborts the outer transaction.
		sp, err := tx.Begin(tenantCtx)
		if err != nil {
			return fmt.Errorf("begin drift incident savepoint: %w", err)
		}
		incident, err := sqlcdb.New(sp).CreateDriftIncident(tenantCtx, sqlcdb.CreateDriftIncidentParams{
			OrgID:                     job.Args.OrgID,
			RepoID:                    spec.RepoID,
			QuarantineRecordID:        rec.ID,
			TestSpecID:                spec.ID,
			TriggerResultID:           job.Args.TestRunResultID,
			ObservedHash:              observedHash,
			ObservedErrorType:         observedFP.ErrorType,
			ObservedNormalizedMessage: observedFP.NormalizedMessage,
			ObservedStackAnchor:       stackAnchorBytes,
			ObservedFailedLocator:     observedFP.FailedLocator,
			ClosestSignatureID:        closestSigID,
			VectorSimilarity:          simParam,
			EmbeddingModel:            embModelParam,
			JudgeModel:                verdict.Model,
			LlmVerdict:                string(verdict.Verdict),
			Confidence:                verdict.Confidence,
			Explanation:               verdict.DiffSummary,
			DiagnosisStatus:           diagStatus,
			AssignedActor:             "",
			ResolutionAction:          resAction,
			ResolutionNotes:           "",
			FixPrUrl:                  "",
			ResolvedByActor:           resBy,
			ResolvedAt:                resolvedAt,
			LlmUsageEventID:           driftJudgeUsageEventID,
		})
		if err != nil {
			_ = sp.Rollback(tenantCtx)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return nil
			}
			return err
		}
		if err := sp.Commit(tenantCtx); err != nil {
			return fmt.Errorf("release drift incident savepoint: %w", err)
		}

		if autoAlias {
			sigRow, err := q.UpsertFailureSignature(tenantCtx, sqlcdb.UpsertFailureSignatureParams{
				OrgID:              job.Args.OrgID,
				QuarantineRecordID: rec.ID,
				StructuralHash:     observedHash,
				ErrorType:          observedFP.ErrorType,
				NormalizedMessage:  observedFP.NormalizedMessage,
				StackAnchor:        stackAnchorBytes,
				FailedLocator:      observedFP.FailedLocator,
				IsPrimary:          false,
				RulesRevision:      resolvedPolicy.Effective.FingerprintRulesRevision,
				RawEvidence:        encodeRawEvidenceJSON(&lockedRawInput),
			})
			if err != nil {
				return err
			}
			if len(obsEmbedding) == drift.EmbeddingDimensions && embeddingModel != "" {
				if err := q.UpdateFailureSignatureEmbedding(tenantCtx, sqlcdb.UpdateFailureSignatureEmbeddingParams{
					OrgID:          job.Args.OrgID,
					ID:             sigRow.ID,
					Embedding1536:  pgvector.NewVector(obsEmbedding),
					EmbeddingModel: pgtype.Text{String: embeddingModel, Valid: true},
				}); err != nil {
					return err
				}
			}
			if err := q.IncrementQuarantineMaskedCIHits(tenantCtx, sqlcdb.IncrementQuarantineMaskedCIHitsParams{
				OrgID: job.Args.OrgID,
				ID:    rec.ID,
			}); err != nil {
				return err
			}

			// If a Burn-In or Heartbeat rerun had already optimistically moved this record into
			// DRIFT_DETECTED on Stage 1 miss, and Stage 2 confirmed this is the SAME signature
			// with zero other active drift incidents, restore the record to QUARANTINED via the
			// centralized state machine so it is never stranded in DRIFT_DETECTED with 0 open incidents.
			if State(rec.Status) == StateDriftDetected {
				remaining, err := q.CountActiveDriftIncidentsByRecord(tenantCtx, sqlcdb.CountActiveDriftIncidentsByRecordParams{
					OrgID:              job.Args.OrgID,
					QuarantineRecordID: rec.ID,
				})
				if err != nil {
					return err
				}
				if remaining == 0 {
					var jobs JobInserter
					if w.svc != nil {
						jobs = w.svc.jobInserter()
					}
					rec, spec, err = transitionRecordSystemTx(tenantCtx, q, tx, jobs, tc, rec, spec, StateDiagnosing, resolvedPolicy, map[string]any{
						"drift_incident_id": incident.ID,
						"trigger":           "stage2_auto_alias_recovery",
					})
					if err != nil {
						return err
					}
					rec, spec, err = transitionRecordSystemTx(tenantCtx, q, tx, jobs, tc, rec, spec, StateQuarantined, resolvedPolicy, map[string]any{
						"drift_incident_id":     incident.ID,
						"alias_signature_id":    sigRow.ID,
						"alias_structural_hash": observedHash,
						"trigger":               "stage2_auto_alias_recovery",
					})
					if err != nil {
						return err
					}
				}
			}

			aliasPayload, err := json.Marshal(map[string]any{
				"drift_incident_id":     incident.ID,
				"quarantine_record_id":  rec.ID,
				"test_spec_id":          spec.ID,
				"trigger_result_id":     job.Args.TestRunResultID,
				"alias_signature_id":    sigRow.ID,
				"alias_structural_hash": observedHash,
				"llm_verdict":           verdict.Verdict,
				"confidence":            verdict.Confidence,
				"vector_similarity":     closestSim,
				"judge_model":           verdict.Model,
				"resolved_policy":       resolvedPolicy,
			})
			if err != nil {
				return err
			}
			_, err = q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
				OrgID:       job.Args.OrgID,
				EventType:   "quarantine.drift.aliased",
				AggregateID: rec.ID,
				ActorID:     tc.ActorID,
				ActorType:   tc.ActorType,
				Payload:     aliasPayload,
			})
			return err
		}

		// NEW_FAILURE_SIGNATURE or UNCERTAIN (or low-confidence/low-similarity SAME):
		// Transition QUARANTINED / CANDIDATE_RECOVERY / PROPOSED_UNQUARANTINE -> DRIFT_DETECTED
		// through the centralized state machine so unverified unquarantine proposals are also paused.
		curState := State(rec.Status)
		if curState == StateQuarantined || curState == StateCandidateRecovery || curState == StateProposedUnquarantine {
			if curState == StateCandidateRecovery {
				if err := q.CancelStaleActiveBurnInJobs(tenantCtx, sqlcdb.CancelStaleActiveBurnInJobsParams{
					OrgID:              job.Args.OrgID,
					QuarantineRecordID: rec.ID,
					RecoveryCycle:      rec.RecoveryCycle,
				}); err != nil {
					return err
				}
			}
			var jobs JobInserter
			if w.svc != nil {
				jobs = w.svc.jobInserter()
			}
			if _, _, err := transitionRecordSystemTx(tenantCtx, q, tx, jobs, tc, rec, spec, StateDriftDetected, resolvedPolicy, map[string]any{
				"drift_incident_id": incident.ID,
				"trigger_result_id": job.Args.TestRunResultID,
				"observed_hash":     observedHash,
				"llm_verdict":       verdict.Verdict,
				"diff_summary":      verdict.DiffSummary,
				"confidence":        verdict.Confidence,
				"vector_similarity": closestSim,
				"judge_model":       verdict.Model,
				"trigger":           "stage2_drift_classify",
			}); err != nil {
				return err
			}
			return q.ResetQuarantineConsecutivePasses(tenantCtx, sqlcdb.ResetQuarantineConsecutivePassesParams{
				OrgID: job.Args.OrgID,
				ID:    rec.ID,
			})
		}

		// Record is already DRIFT_DETECTED, DIAGNOSING, or another active state:
		// record immutable audit event for the additional drift incident without invalid transition.
		obsPayload, err := json.Marshal(map[string]any{
			"drift_incident_id":    incident.ID,
			"quarantine_record_id": rec.ID,
			"test_spec_id":         spec.ID,
			"trigger_result_id":    job.Args.TestRunResultID,
			"observed_hash":        observedHash,
			"llm_verdict":          verdict.Verdict,
			"confidence":           verdict.Confidence,
			"vector_similarity":    closestSim,
			"judge_model":          verdict.Model,
			"current_state":        curState,
			"resolved_policy":      resolvedPolicy,
		})
		if err != nil {
			return err
		}
		_, err = q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
			OrgID:       job.Args.OrgID,
			EventType:   "quarantine.drift.observed",
			AggregateID: rec.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     obsPayload,
		})
		return err
	})
	if err != nil {
		// Propagate DB persistence failures BEFORE any JobCancel so River retries on transient DB errors (Invariant #24).
		return err
	}
	if cancelAfterPersist != nil {
		return river.JobCancel(cancelAfterPersist)
	}
	return nil
}

func (w *DriftClassifyWorker) reconcileAlreadyKnownDriftState(
	tenantCtx context.Context,
	tc tenant.Context,
	recordID, specID uuid.UUID,
	expectedCycle int32,
	observedHash string,
) error {
	return tenant.WithTenantQueries(tenantCtx, w.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		spec, err := q.GetTestSpecByIDForUpdate(tenantCtx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    specID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		rec, err := q.GetQuarantineRecordByIDForUpdate(tenantCtx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    recordID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if rec.ResolvedAt != nil || rec.RecoveryCycle != expectedCycle || State(rec.Status) != StateDriftDetected {
			return nil
		}
		remaining, err := q.CountActiveDriftIncidentsByRecord(tenantCtx, sqlcdb.CountActiveDriftIncidentsByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: rec.ID,
		})
		if err != nil {
			return err
		}
		if remaining > 0 {
			return nil
		}
		resolvedPolicy, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, tc.OrgID, spec.RepoID, &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		})
		if err != nil {
			return err
		}
		var jobs JobInserter
		if w.svc != nil {
			jobs = w.svc.jobInserter()
		}
		rec, spec, err = transitionRecordSystemTx(tenantCtx, q, tx, jobs, tc, rec, spec, StateDiagnosing, resolvedPolicy, map[string]any{
			"observed_hash": observedHash,
			"trigger":       "stage2_known_signature_recovery",
		})
		if err != nil {
			return err
		}
		_, _, err = transitionRecordSystemTx(tenantCtx, q, tx, jobs, tc, rec, spec, StateQuarantined, resolvedPolicy, map[string]any{
			"observed_hash": observedHash,
			"trigger":       "stage2_known_signature_recovery",
		})
		return err
	})
}

func clampSimilarity(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v > 1.0 {
		return 1.0
	}
	if v < -1.0 {
		return -1.0
	}
	return v
}

func logSanitizedProviderError(logger *slog.Logger, msg string, orgID, recordID uuid.UUID, err error, attempt, maxAttempts int) {
	statusCode := 0
	retryable := drift.IsRetryable(err)
	var ce *drift.ClassifyError
	if errors.As(err, &ce) {
		statusCode = ce.StatusCode
	}
	logger.Warn(msg,
		"org_id", orgID,
		"quarantine_record_id", recordID,
		"status_code", statusCode,
		"retryable", retryable,
		"attempt", attempt,
		"max_attempts", maxAttempts,
	)
}

// compile-time check that policy package remains referenced for ResolvedPolicySnapshot provenance.
var _ policy.ResolvedPolicySnapshot
