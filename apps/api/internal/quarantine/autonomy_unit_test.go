package quarantine

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
)

func TestEnrichHumanOverrideFromSpec_HumanLockedUsesLockMetadataOverExpiredOverride(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	expiredCooldown := now.Add(-2 * time.Hour)
	oldOverrideAt := now.Add(-26 * time.Hour)
	lockedAt := now.Add(-5 * time.Minute)

	specMeta := sqlcdb.GetTestSpecDetailByIDRow{
		ReproposeCooldownUntil:  &expiredCooldown,
		LastHumanOverrideBy:     pgtype.Text{String: "alice", Valid: true},
		LastHumanOverrideReason: "alice old rejection",
		LastHumanOverrideAt:     &oldOverrideAt,
		HumanLocked:             true,
		HumanLockedBy:           pgtype.Text{String: "bob", Valid: true},
		HumanLockReason:         "critical checkout path",
		HumanLockedAt:           &lockedAt,
	}

	got := enrichHumanOverrideFromSpec(nil, QuarantineDetailDTO{}, specMeta)
	if got == nil {
		t.Fatalf("expected non-nil HumanOverrideContextDTO for HUMAN_LOCKED spec")
	}
	if got.Decision != "HUMAN_LOCKED" {
		t.Fatalf("expected Decision=HUMAN_LOCKED, got %q", got.Decision)
	}
	if got.DecidedByUser != "bob" {
		t.Fatalf("expected DecidedByUser=bob, got %q", got.DecidedByUser)
	}
	if got.Reason != "critical checkout path" {
		t.Fatalf("expected Reason='critical checkout path', got %q", got.Reason)
	}
	if got.DecidedAt == nil || !got.DecidedAt.Equal(lockedAt) {
		t.Fatalf("expected DecidedAt=%v, got %v", lockedAt, got.DecidedAt)
	}
	if !got.HumanLocked {
		t.Fatalf("expected HumanLocked=true")
	}
}

func TestEnrichHumanOverrideFromSpec_ActiveCooldownUsesOverrideMetadata(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	activeCooldown := now.Add(12 * time.Hour)
	overrideAt := now.Add(-1 * time.Hour)

	specMeta := sqlcdb.GetTestSpecDetailByIDRow{
		ReproposeCooldownUntil:  &activeCooldown,
		LastHumanOverrideBy:     pgtype.Text{String: "alice", Valid: true},
		LastHumanOverrideReason: "real regression on checkout",
		LastHumanOverrideAt:     &overrideAt,
		HumanLocked:             false,
	}

	got := enrichHumanOverrideFromSpec(nil, QuarantineDetailDTO{}, specMeta)
	if got == nil {
		t.Fatalf("expected non-nil HumanOverrideContextDTO for active cooldown")
	}
	if got.Decision != "COOLDOWN_ACTIVE" {
		t.Fatalf("expected Decision=COOLDOWN_ACTIVE, got %q", got.Decision)
	}
	if got.DecidedByUser != "alice" || got.Reason != "real regression on checkout" {
		t.Fatalf("unexpected override metadata: %+v", got)
	}
	if got.DecidedAt == nil || !got.DecidedAt.Equal(overrideAt) {
		t.Fatalf("expected DecidedAt=%v, got %v", overrideAt, got.DecidedAt)
	}
}
