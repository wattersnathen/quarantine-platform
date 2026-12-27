package quarantine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	DefaultAnalyticsWindowDays = 30
	MinAnalyticsWindowDays     = 1
	MaxAnalyticsWindowDays     = 365
)

// AnalyticsOverviewInput filters GET /api/v1/analytics/overview.
type AnalyticsOverviewInput struct {
	Days   int
	RepoID *uuid.UUID
}

// AnalyticsSummaryDTO holds executive-level KPI rollups for the selected window.
type AnalyticsSummaryDTO struct {
	CIRunsTotal                int64    `json:"ci_runs_total"`
	CIRunsUnblocked            int64    `json:"ci_runs_unblocked"`
	CIUnblockedRatePct         float64  `json:"ci_unblocked_rate_pct"`
	MaskedKnownFailures        int64    `json:"masked_known_failures"`
	SkippedByManifestCount     int64    `json:"skipped_by_manifest_count"`
	TotalNoiseEventsSaved      int64    `json:"total_noise_events_saved"`
	DriftDetectedCount         int64    `json:"drift_detected_count"`
	UnquarantinedFailuresCount int64    `json:"unquarantined_failures_count"`
	ActiveQuarantines          int64    `json:"active_quarantines"`
	TotalBudgetCapacity        int64    `json:"total_budget_capacity"`
	BudgetUtilizationPct       float64  `json:"budget_utilization_pct"`
	SLABreachedActive          int64    `json:"sla_breached_active"`
	QuarantinesActivated       int64    `json:"quarantines_activated"`
	QuarantinesUnquarantined   int64    `json:"quarantines_unquarantined"`
	QuarantinesRetired         int64    `json:"quarantines_retired"`
	MTTUMeanHours              *float64 `json:"mttu_mean_hours"`
	MTTUMedianHours            *float64 `json:"mttu_median_hours"`
	MTTUSampleSize             int64    `json:"mttu_sample_size"`
}

// AnalyticsDailyPointDTO represents one UTC day bucket in the trend series.
type AnalyticsDailyPointDTO struct {
	Date                     string `json:"date"`
	CIRunsTotal              int64  `json:"ci_runs_total"`
	CIRunsUnblocked          int64  `json:"ci_runs_unblocked"`
	MaskedKnownFailures      int64  `json:"masked_known_failures"`
	SkippedByManifestCount   int64  `json:"skipped_by_manifest_count"`
	DriftDetectedCount       int64  `json:"drift_detected_count"`
	QuarantinesActivated     int64  `json:"quarantines_activated"`
	QuarantinesUnquarantined int64  `json:"quarantines_unquarantined"`
	QuarantinesRetired       int64  `json:"quarantines_retired"`
}

// RepoBudgetMetricsDTO summarizes live quarantine debt vs. resolved budget cap plus window savings for one repo.
type RepoBudgetMetricsDTO struct {
	RepoID                 uuid.UUID `json:"repo_id"`
	GithubFullName         string    `json:"github_full_name"`
	ActiveQuarantines      int64     `json:"active_quarantines"`
	MaxQuarantinedSpecs    int       `json:"max_quarantined_specs"`
	UtilizationPct         float64   `json:"utilization_pct"`
	SLABreachedCount       int64     `json:"sla_breached_count"`
	CIRunsUnblocked        int64     `json:"ci_runs_unblocked"`
	MaskedKnownFailures    int64     `json:"masked_known_failures"`
	SkippedByManifestCount int64     `json:"skipped_by_manifest_count"`
	MTTUMeanHours          *float64  `json:"mttu_mean_hours"`
}

// TeamSLAHeatmapRowDTO aggregates active quarantine debt and SLA escalation tiers by owning team/handle.
type TeamSLAHeatmapRowDTO struct {
	Team               string   `json:"team"`
	ActiveTotal        int64    `json:"active_total"`
	WithinSLA          int64    `json:"within_sla"`
	BreachedTier1      int64    `json:"breached_tier_1"`
	BreachedTier2      int64    `json:"breached_tier_2"`
	BreachedTier3      int64    `json:"breached_tier_3"`
	BreachedTotal      int64    `json:"breached_total"`
	MaskedCIHits       int64    `json:"masked_ci_hits"`
	OldestOverdueHours *float64 `json:"oldest_overdue_hours"`
}

// StateBreakdownItemDTO counts currently unresolved quarantine records by lifecycle state.
type StateBreakdownItemDTO struct {
	Status State `json:"status"`
	Count  int64 `json:"count"`
}

// AnalyticsOverviewDTO is returned by GET /api/v1/analytics/overview.
type AnalyticsOverviewDTO struct {
	WindowDays     int                      `json:"window_days"`
	FromDate       string                   `json:"from_date"`
	ToDate         string                   `json:"to_date"`
	RepoID         *uuid.UUID               `json:"repo_id"`
	GeneratedAt    time.Time                `json:"generated_at"`
	Summary        AnalyticsSummaryDTO      `json:"summary"`
	DailySeries    []AnalyticsDailyPointDTO `json:"daily_series"`
	RepoBudgets    []RepoBudgetMetricsDTO   `json:"repo_budgets"`
	TeamSLAHeatmap []TeamSLAHeatmapRowDTO   `json:"team_sla_heatmap"`
	StateBreakdown []StateBreakdownItemDTO  `json:"state_breakdown"`
}

// GetAnalyticsOverview returns tenant-isolated CI noise-saved, MTTU, budget utilization,
// and team SLA breach analytics backed by pre-computed daily rollups and org_id-leading indexes.
func (s *Service) GetAnalyticsOverview(ctx context.Context, in AnalyticsOverviewInput) (AnalyticsOverviewDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return AnalyticsOverviewDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return AnalyticsOverviewDTO{}, ErrRecordScopeMismatch
	}

	days := in.Days
	if days == 0 {
		days = DefaultAnalyticsWindowDays
	}
	if days < MinAnalyticsWindowDays || days > MaxAnalyticsWindowDays {
		return AnalyticsOverviewDTO{}, fmt.Errorf("%w: days must be between %d and %d", ErrValidation, MinAnalyticsWindowDays, MaxAnalyticsWindowDays)
	}

	repoFilter := in.RepoID
	if tc.RepoID != nil {
		if repoFilter != nil && *repoFilter != *tc.RepoID {
			return AnalyticsOverviewDTO{}, ErrRepoScopeMismatch
		}
		repoCopy := *tc.RepoID
		repoFilter = &repoCopy
	}

	var out AnalyticsOverviewDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		now := time.Now().UTC()
		toDate := utcDayFloor(now)
		fromDate := toDate.AddDate(0, 0, -(days - 1))
		resolvedStart := fromDate
		resolvedEnd := toDate.AddDate(0, 0, 1)

		orgRow, err := q.GetOrganizationByID(ctx, tc.OrgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		var scopedRepos []sqlcdb.Repository
		if repoFilter != nil {
			repoRow, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
				OrgID: tc.OrgID,
				ID:    *repoFilter,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			scopedRepos = []sqlcdb.Repository{repoRow}
		} else {
			scopedRepos, err = q.ListRepositories(ctx, tc.OrgID)
			if err != nil {
				return err
			}
		}

		fromPG := pgtype.Date{Time: fromDate, Valid: true}
		toPG := pgtype.Date{Time: toDate, Valid: true}

		dailyRows, err := q.ListAnalyticsDailySeries(ctx, sqlcdb.ListAnalyticsDailySeriesParams{
			OrgID:        tc.OrgID,
			BucketDate:   fromPG,
			BucketDate_2: toPG,
			RepoID:       repoFilter,
		})
		if err != nil {
			return err
		}

		repoRollups, err := q.ListAnalyticsRepoWindowRollups(ctx, sqlcdb.ListAnalyticsRepoWindowRollupsParams{
			OrgID:        tc.OrgID,
			BucketDate:   fromPG,
			BucketDate_2: toPG,
			RepoID:       repoFilter,
		})
		if err != nil {
			return err
		}

		activeCounts, err := q.ListActiveQuarantineCountsByRepo(ctx, sqlcdb.ListActiveQuarantineCountsByRepoParams{
			OrgID:    tc.OrgID,
			SlaDueAt: &now,
			RepoID:   repoFilter,
		})
		if err != nil {
			return err
		}

		slaRows, err := q.ListActiveQuarantineSLARows(ctx, sqlcdb.ListActiveQuarantineSLARowsParams{
			OrgID:  tc.OrgID,
			RepoID: repoFilter,
		})
		if err != nil {
			return err
		}

		mttuRow, err := q.GetMTTUWindowStats(ctx, sqlcdb.GetMTTUWindowStatsParams{
			OrgID:        tc.OrgID,
			ResolvedAt:   &resolvedStart,
			ResolvedAt_2: &resolvedEnd,
			RepoID:       repoFilter,
		})
		if err != nil {
			return err
		}

		statusRows, err := q.ListUnresolvedStatusBreakdown(ctx, sqlcdb.ListUnresolvedStatusBreakdownParams{
			OrgID:  tc.OrgID,
			RepoID: repoFilter,
		})
		if err != nil {
			return err
		}

		// Build dense UTC day series (zero-filled for quiet days) and sum window totals.
		byDate := make(map[string]sqlcdb.ListAnalyticsDailySeriesRow, len(dailyRows))
		var summary AnalyticsSummaryDTO
		for _, r := range dailyRows {
			if r.BucketDate.Valid {
				byDate[r.BucketDate.Time.UTC().Format("2006-01-02")] = r
			}
			summary.CIRunsTotal += r.CiRunsTotal
			summary.CIRunsUnblocked += r.CiRunsUnblocked
			summary.MaskedKnownFailures += r.MaskedKnownFailures
			summary.SkippedByManifestCount += r.SkippedByManifestCount
			summary.DriftDetectedCount += r.DriftDetectedCount
			summary.UnquarantinedFailuresCount += r.UnquarantinedFailuresCount
			summary.QuarantinesActivated += r.QuarantinesActivated
			summary.QuarantinesUnquarantined += r.QuarantinesUnquarantined
			summary.QuarantinesRetired += r.QuarantinesRetired
		}

		dailySeries := make([]AnalyticsDailyPointDTO, 0, days)
		for d := 0; d < days; d++ {
			dateStr := fromDate.AddDate(0, 0, d).Format("2006-01-02")
			pt := AnalyticsDailyPointDTO{Date: dateStr}
			if row, ok := byDate[dateStr]; ok {
				pt.CIRunsTotal = row.CiRunsTotal
				pt.CIRunsUnblocked = row.CiRunsUnblocked
				pt.MaskedKnownFailures = row.MaskedKnownFailures
				pt.SkippedByManifestCount = row.SkippedByManifestCount
				pt.DriftDetectedCount = row.DriftDetectedCount
				pt.QuarantinesActivated = row.QuarantinesActivated
				pt.QuarantinesUnquarantined = row.QuarantinesUnquarantined
				pt.QuarantinesRetired = row.QuarantinesRetired
			}
			dailySeries = append(dailySeries, pt)
		}

		summary.TotalNoiseEventsSaved = summary.MaskedKnownFailures + summary.SkippedByManifestCount
		if summary.CIRunsTotal > 0 {
			summary.CIUnblockedRatePct = round1(float64(summary.CIRunsUnblocked) * 100.0 / float64(summary.CIRunsTotal))
		}

		// MTTU stats come strictly from resolved HEALTHY records with quarantined_at IS NOT NULL
		// (RETIRED specs and rejected proposals never skew MTTU).
		summary.MTTUSampleSize = mttuRow.SampleSize
		if mttuRow.SampleSize > 0 {
			meanHrs := round2(mttuRow.MeanSeconds / 3600.0)
			medianHrs := round2(mttuRow.MedianSeconds / 3600.0)
			summary.MTTUMeanHours = &meanHrs
			summary.MTTUMedianHours = &medianHrs
		}

		// Assemble per-repo budget utilization & window savings using resolved policy caps (Invariant #7).
		rollupByRepo := make(map[uuid.UUID]sqlcdb.ListAnalyticsRepoWindowRollupsRow, len(repoRollups))
		for _, r := range repoRollups {
			rollupByRepo[r.RepoID] = r
		}
		activeByRepo := make(map[uuid.UUID]sqlcdb.ListActiveQuarantineCountsByRepoRow, len(activeCounts))
		for _, r := range activeCounts {
			activeByRepo[r.RepoID] = r
		}

		repoByID := make(map[uuid.UUID]sqlcdb.Repository, len(scopedRepos))
		repoBudgets := make([]RepoBudgetMetricsDTO, 0, len(scopedRepos))
		for _, repoRow := range scopedRepos {
			repoByID[repoRow.ID] = repoRow
			snap := resolveSnapshotFromRows(orgRow, repoRow, nil)
			maxCap := snap.Effective.MaxQuarantinedSpecs
			act := activeByRepo[repoRow.ID]
			roll := rollupByRepo[repoRow.ID]

			var utilPct float64
			if maxCap > 0 {
				utilPct = round1(float64(act.ActiveCount) * 100.0 / float64(maxCap))
			}

			var repoMTTU *float64
			if roll.QuarantinesUnquarantined > 0 {
				v := round2((float64(roll.UnquarantineDurationSecondsSum) / float64(roll.QuarantinesUnquarantined)) / 3600.0)
				repoMTTU = &v
			}

			summary.ActiveQuarantines += act.ActiveCount
			summary.SLABreachedActive += act.SlaBreachedCount
			summary.TotalBudgetCapacity += int64(maxCap)

			repoBudgets = append(repoBudgets, RepoBudgetMetricsDTO{
				RepoID:                 repoRow.ID,
				GithubFullName:         repoRow.GithubFullName,
				ActiveQuarantines:      act.ActiveCount,
				MaxQuarantinedSpecs:    maxCap,
				UtilizationPct:         utilPct,
				SLABreachedCount:       act.SlaBreachedCount,
				CIRunsUnblocked:        roll.CiRunsUnblocked,
				MaskedKnownFailures:    roll.MaskedKnownFailures,
				SkippedByManifestCount: roll.SkippedByManifestCount,
				MTTUMeanHours:          repoMTTU,
			})
		}

		sort.Slice(repoBudgets, func(i, j int) bool {
			if repoBudgets[i].UtilizationPct != repoBudgets[j].UtilizationPct {
				return repoBudgets[i].UtilizationPct > repoBudgets[j].UtilizationPct
			}
			if repoBudgets[i].ActiveQuarantines != repoBudgets[j].ActiveQuarantines {
				return repoBudgets[i].ActiveQuarantines > repoBudgets[j].ActiveQuarantines
			}
			return repoBudgets[i].GithubFullName < repoBudgets[j].GithubFullName
		})

		if summary.TotalBudgetCapacity > 0 {
			summary.BudgetUtilizationPct = round1(float64(summary.ActiveQuarantines) * 100.0 / float64(summary.TotalBudgetCapacity))
		}

		// Aggregate team SLA heatmap using live spec-resolved escalation policy
		// (max(sla_notified_tier, computeSLATier)) for 100% parity with SLASweepWorker & spec_overrides.
		type teamAgg struct {
			row              TeamSLAHeatmapRowDTO
			maxOverdueSec    float64
			hasOverdueRecord bool
		}
		teamAggs := make(map[string]*teamAgg)
		for _, r := range slaRows {
			teamName := strings.TrimSpace(r.OwnerTeam)
			if teamName == "" {
				teamName = strings.TrimSpace(r.OwnerHandle)
			}
			if teamName == "" {
				teamName = "Unassigned"
			}
			agg, ok := teamAggs[teamName]
			if !ok {
				agg = &teamAgg{row: TeamSLAHeatmapRowDTO{Team: teamName}}
				teamAggs[teamName] = agg
			}
			agg.row.ActiveTotal++
			agg.row.MaskedCIHits += int64(r.MaskedCiHits)

			if r.SlaDueAt == nil || r.SlaDueAt.After(now) {
				agg.row.WithinSLA++
				continue
			}

			agg.row.BreachedTotal++
			overdueSec := now.Sub(*r.SlaDueAt).Seconds()
			if overdueSec < 0 {
				overdueSec = 0
			}
			if !agg.hasOverdueRecord || overdueSec > agg.maxOverdueSec {
				agg.hasOverdueRecord = true
				agg.maxOverdueSec = overdueSec
			}

			eff := policy.PlatformDefaults()
			if repoRow, found := repoByID[r.RepoID]; found {
				snap := resolveSnapshotFromRows(orgRow, repoRow, &policy.SpecMatchContext{
					FilePath: r.FilePath,
					Suite:    r.Suite,
					Variant:  r.VariantKey,
				})
				eff = snap.Effective
			}
			liveTier, _ := computeSLATier(*r.SlaDueAt, now, eff)
			tier := r.SlaNotifiedTier
			if liveTier > tier {
				tier = liveTier
			}
			switch {
			case tier >= SLATierEM:
				agg.row.BreachedTier3++
			case tier == SLATierTeam:
				agg.row.BreachedTier2++
			default:
				agg.row.BreachedTier1++
			}
		}

		teamHeatmap := make([]TeamSLAHeatmapRowDTO, 0, len(teamAggs))
		for _, agg := range teamAggs {
			if agg.hasOverdueRecord {
				v := round1(agg.maxOverdueSec / 3600.0)
				agg.row.OldestOverdueHours = &v
			}
			teamHeatmap = append(teamHeatmap, agg.row)
		}
		sort.Slice(teamHeatmap, func(i, j int) bool {
			if teamHeatmap[i].BreachedTotal != teamHeatmap[j].BreachedTotal {
				return teamHeatmap[i].BreachedTotal > teamHeatmap[j].BreachedTotal
			}
			if teamHeatmap[i].ActiveTotal != teamHeatmap[j].ActiveTotal {
				return teamHeatmap[i].ActiveTotal > teamHeatmap[j].ActiveTotal
			}
			return teamHeatmap[i].Team < teamHeatmap[j].Team
		})

		stateBreakdown := make([]StateBreakdownItemDTO, 0, len(statusRows))
		for _, r := range statusRows {
			stateBreakdown = append(stateBreakdown, StateBreakdownItemDTO{
				Status: State(r.Status),
				Count:  r.RecordCount,
			})
		}

		out = AnalyticsOverviewDTO{
			WindowDays:     days,
			FromDate:       fromDate.Format("2006-01-02"),
			ToDate:         toDate.Format("2006-01-02"),
			RepoID:         repoFilter,
			GeneratedAt:    now,
			Summary:        summary,
			DailySeries:    dailySeries,
			RepoBudgets:    repoBudgets,
			TeamSLAHeatmap: teamHeatmap,
			StateBreakdown: stateBreakdown,
		}
		return nil
	})

	return out, err
}

// recordAnalyticsDailyRunTx atomically increments analytics_daily_repo_metrics inside the
// same WithTenantTx as POST /api/v1/ingest/runs (strictly leaf-ordered to prevent lock inversions).
// Only organic CI runs (run_type = 'ci' and not bound to a platform rerun_job_id) contribute to
// CI build noise-saved rollups.
func recordAnalyticsDailyRunTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, repoID uuid.UUID,
	runType string,
	isBoundRerun bool,
	ciVerdict string,
	summary IngestRunSummary,
	runCreatedAt time.Time,
) error {
	if runType != "ci" || isBoundRerun {
		return nil
	}

	var unblocked int32
	if ciVerdict == VerdictPass && (summary.QuarantinedKnown+summary.SkippedByManifest+summary.QuarantinedDrift) > 0 {
		unblocked = 1
	}

	return q.UpsertAnalyticsDailyRunMetrics(ctx, sqlcdb.UpsertAnalyticsDailyRunMetricsParams{
		OrgID:                      orgID,
		RepoID:                     repoID,
		BucketDate:                 pgtype.Date{Time: utcDayFloor(runCreatedAt), Valid: true},
		CiRunsTotal:                1,
		CiRunsUnblocked:            unblocked,
		MaskedKnownFailures:        int32(summary.QuarantinedKnown),
		SkippedByManifestCount:     int32(summary.SkippedByManifest),
		DriftDetectedCount:         int32(summary.QuarantinedDrift),
		UnquarantinedFailuresCount: int32(summary.UnquarantinedFailures + summary.RegressionEscalatedFailures),
	})
}

// recordAnalyticsLifecycleTransitionTx atomically records quarantine activation, unquarantine
// (with exact MTTU duration in seconds), or retirement into analytics_daily_repo_metrics inside
// the same WithTenantTx as the centralized state-machine transition (Invariants #8, #9, #10).
func recordAnalyticsLifecycleTransitionTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, repoID uuid.UUID,
	toState State,
	prevQuarantinedAt, newQuarantinedAt, newResolvedAt *time.Time,
) error {
	var activated, unquarantined, retired int32
	var durSeconds int64
	var bucketTime time.Time

	switch {
	case toState == StateQuarantined && prevQuarantinedAt == nil && newQuarantinedAt != nil:
		activated = 1
		bucketTime = *newQuarantinedAt
	case toState == StateHealthy && prevQuarantinedAt != nil && newResolvedAt != nil:
		unquarantined = 1
		bucketTime = *newResolvedAt
		if diff := newResolvedAt.Sub(*prevQuarantinedAt); diff > 0 {
			durSeconds = int64(diff.Seconds())
		}
	case toState == StateRetired && newResolvedAt != nil:
		retired = 1
		bucketTime = *newResolvedAt
	default:
		return nil
	}

	return q.UpsertAnalyticsDailyLifecycleMetrics(ctx, sqlcdb.UpsertAnalyticsDailyLifecycleMetricsParams{
		OrgID:                          orgID,
		RepoID:                         repoID,
		BucketDate:                     pgtype.Date{Time: utcDayFloor(bucketTime), Valid: true},
		QuarantinesActivated:           activated,
		QuarantinesUnquarantined:       unquarantined,
		QuarantinesRetired:             retired,
		UnquarantineDurationSecondsSum: durSeconds,
	})
}

func utcDayFloor(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
