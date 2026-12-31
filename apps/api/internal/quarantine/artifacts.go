package quarantine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

const (
	// MaxArtifactSizeBytes enforces a 50 MiB ceiling for uploaded Playwright traces & screenshots.
	MaxArtifactSizeBytes int64 = 50 << 20
	// MaxArtifactPreviewBytes caps server-side inline text/markdown previews (e.g., error-context.md) at 128 KiB.
	MaxArtifactPreviewBytes = 128 << 10
	maxArtifactNameLen      = 120
	maxArtifactFilenameLen  = 120
)

var (
	// ErrStorageUnconfigured signals that S3/R2 artifact storage is not configured (HTTP 503).
	ErrStorageUnconfigured = errors.New("artifact storage is not configured")
	// ErrArtifactPreviewUnsupported signals that the artifact's MIME type is not eligible for inline text preview (HTTP 415).
	ErrArtifactPreviewUnsupported = errors.New("artifact content type does not support inline text preview")
	// ErrArtifactUpstreamFailed signals that fetching the artifact from S3/R2/MinIO failed (HTTP 502).
	ErrArtifactUpstreamFailed = errors.New("failed to fetch artifact content from storage")

	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// Allowlist of safe artifact MIME types (strictly excludes HTML, SVG, JS to prevent stored XSS).
	allowedArtifactContentTypes = map[string]bool{
		"application/zip":          true,
		"image/png":                true,
		"image/jpeg":               true,
		"image/webp":               true,
		"video/webm":               true,
		"text/plain":               true,
		"text/markdown":            true,
		"application/json":         true,
		"application/octet-stream": true,
	}

	inlineSafeImageTypes = map[string]bool{
		"image/png":  true,
		"image/jpeg": true,
		"image/webp": true,
	}

	inlineSafeTextPreviewTypes = map[string]bool{
		"text/markdown":    true,
		"text/plain":       true,
		"application/json": true,
	}

	// Shared HTTP client for bounded internal object-storage previews: avoids per-request
	// transport/socket leaks, disables ambient proxies, and strictly blocks redirects (Invariant #23).
	artifactPreviewHTTPClient = newArtifactPreviewHTTPClient()
)

func newArtifactPreviewHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{
		Timeout:   8 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// PresignArtifactUploadInput captures POST /api/v1/artifacts/presign parameters.
type PresignArtifactUploadInput struct {
	RepoID      uuid.UUID
	TestRunID   *uuid.UUID
	Name        string
	Filename    string
	ContentType string
	SizeBytes   int64
	SHA256Hex   string
}

// PresignArtifactUploadResponse is returned by POST /api/v1/artifacts/presign.
type PresignArtifactUploadResponse struct {
	ArtifactID  uuid.UUID                  `json:"artifact_id"`
	RepoID      uuid.UUID                  `json:"repo_id"`
	ObjectKey   string                     `json:"object_key"`
	Name        string                     `json:"name"`
	Filename    string                     `json:"filename"`
	ContentType string                     `json:"content_type"`
	SizeBytes   int64                      `json:"size_bytes"`
	Upload      artifacts.PresignedRequest `json:"upload"`
}

// PresignArtifactDownloadResponse is returned by GET /api/v1/artifacts/{id}/download-url.
type PresignArtifactDownloadResponse struct {
	ArtifactID  uuid.UUID                  `json:"artifact_id"`
	Name        string                     `json:"name"`
	Filename    string                     `json:"filename"`
	ContentType string                     `json:"content_type"`
	SizeBytes   int64                      `json:"size_bytes"`
	Download    artifacts.PresignedRequest `json:"download"`
}

// ArtifactContentResponse is returned by GET /api/v1/artifacts/{id}/content for bounded
// inline previews of text/markdown/JSON artifacts (such as Playwright error-context.md).
type ArtifactContentResponse struct {
	ArtifactID  uuid.UUID `json:"artifact_id"`
	Name        string    `json:"name"`
	Filename    string    `json:"filename"`
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	Content     string    `json:"content"`
	Truncated   bool      `json:"truncated"`
}

// SetArtifactPresigner attaches the S3/R2 presigner to the domain service.
func (s *Service) SetArtifactPresigner(p artifacts.Presigner) {
	s.jobsMu.Lock()
	s.artifactPresigner = p
	s.jobsMu.Unlock()
}

func (s *Service) getArtifactPresigner() artifacts.Presigner {
	s.jobsMu.RLock()
	p := s.artifactPresigner
	s.jobsMu.RUnlock()
	return p
}

// PresignArtifactUpload validates tenant/repo ownership and metadata, registers a PENDING
// artifact row inside WithTenantTx under tenant-prefixed key orgs/{org_id}/repos/{repo_id}/...,
// and returns a short-lived SigV4 PUT directive. Fails closed when storage is unconfigured.
func (s *Service) PresignArtifactUpload(ctx context.Context, in PresignArtifactUploadInput) (PresignArtifactUploadResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return PresignArtifactUploadResponse{}, tenant.ErrMissingTenantContext
	}
	presigner := s.getArtifactPresigner()
	if artifacts.IsUnconfigured(presigner) {
		return PresignArtifactUploadResponse{}, ErrStorageUnconfigured
	}
	if in.RepoID == uuid.Nil {
		return PresignArtifactUploadResponse{}, fmt.Errorf("%w: repo_id is required", ErrValidation)
	}
	if !tc.AllowsRepo(in.RepoID) {
		return PresignArtifactUploadResponse{}, ErrRepoScopeMismatch
	}

	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > maxArtifactNameLen || !utf8.ValidString(name) || strings.ContainsRune(name, '\x00') {
		return PresignArtifactUploadResponse{}, fmt.Errorf("%w: name is required, valid UTF-8 without NUL bytes, and must be <= %d characters", ErrValidation, maxArtifactNameLen)
	}

	cleanFilename := sanitizeArtifactFilename(in.Filename)
	if cleanFilename == "" {
		return PresignArtifactUploadResponse{}, fmt.Errorf("%w: filename is required", ErrValidation)
	}

	normCT, err := normalizeAndValidateContentType(in.ContentType)
	if err != nil {
		return PresignArtifactUploadResponse{}, err
	}

	if in.SizeBytes <= 0 || in.SizeBytes > MaxArtifactSizeBytes {
		return PresignArtifactUploadResponse{}, fmt.Errorf("%w: size_bytes must be between 1 and %d bytes", ErrValidation, MaxArtifactSizeBytes)
	}

	shaHex := strings.ToLower(strings.TrimSpace(in.SHA256Hex))
	if shaHex != "" && !sha256HexRe.MatchString(shaHex) {
		return PresignArtifactUploadResponse{}, fmt.Errorf("%w: sha256_hex must be a 64-character lowercase hex string", ErrValidation)
	}

	var resp PresignArtifactUploadResponse
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// Verify repo exists in the authenticated org under FORCE ROW LEVEL SECURITY.
		if _, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    in.RepoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		runBucket := "pending/" + time.Now().UTC().Format("2006-01-02")
		if in.TestRunID != nil {
			runRow, err := q.GetTestRunByID(ctx, sqlcdb.GetTestRunByIDParams{
				OrgID: tc.OrgID,
				ID:    *in.TestRunID,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			if runRow.RepoID != in.RepoID {
				return fmt.Errorf("%w: test_run_id does not belong to repo_id", ErrValidation)
			}
			runBucket = runRow.ID.String()
		}

		artifactID := uuid.New()
		// Invariant #5: strictly tenant + repo prefixed object storage path.
		objectKey := fmt.Sprintf("orgs/%s/repos/%s/runs/%s/%s/%s",
			tc.OrgID.String(),
			in.RepoID.String(),
			runBucket,
			artifactID.String(),
			cleanFilename,
		)

		// Pure local HMAC SigV4 signing (zero outbound network I/O inside DB tx).
		directive, err := presigner.PresignPut(ctx, artifacts.PutObjectInput{
			ObjectKey:   objectKey,
			ContentType: normCT,
			SizeBytes:   in.SizeBytes,
		})
		if err != nil {
			if errors.Is(err, artifacts.ErrStorageUnconfigured) {
				return ErrStorageUnconfigured
			}
			return err
		}

		row, err := q.CreateArtifact(ctx, sqlcdb.CreateArtifactParams{
			ID:             artifactID,
			OrgID:          tc.OrgID,
			RepoID:         in.RepoID,
			TestRunID:      in.TestRunID,
			ObjectKey:      objectKey,
			Name:           name,
			Filename:       cleanFilename,
			ContentType:    normCT,
			SizeBytes:      in.SizeBytes,
			Sha256Hex:      shaHex,
			CreatedByActor: tc.ActorID,
		})
		if err != nil {
			return err
		}

		resp = PresignArtifactUploadResponse{
			ArtifactID:  row.ID,
			RepoID:      row.RepoID,
			ObjectKey:   row.ObjectKey,
			Name:        row.Name,
			Filename:    row.Filename,
			ContentType: row.ContentType,
			SizeBytes:   row.SizeBytes,
			Upload:      directive,
		}
		return nil
	})
	return resp, err
}

// GetArtifactDownloadURL verifies tenant ownership via RLS and repo scope, enforces
// tenant-prefix defense-in-depth, and mints a short-lived SigV4 GET URL.
func (s *Service) GetArtifactDownloadURL(ctx context.Context, artifactID uuid.UUID) (PresignArtifactDownloadResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return PresignArtifactDownloadResponse{}, tenant.ErrMissingTenantContext
	}
	presigner := s.getArtifactPresigner()
	if artifacts.IsUnconfigured(presigner) {
		return PresignArtifactDownloadResponse{}, ErrStorageUnconfigured
	}
	if artifactID == uuid.Nil {
		return PresignArtifactDownloadResponse{}, fmt.Errorf("%w: invalid artifact id", ErrValidation)
	}

	var art sqlcdb.Artifact
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, err := q.GetArtifactByID(ctx, sqlcdb.GetArtifactByIDParams{
			OrgID: tc.OrgID,
			ID:    artifactID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !tc.AllowsRepo(row.RepoID) {
			return ErrRepoScopeMismatch
		}
		if tc.QuarantineRecordID != nil {
			belongs, bErr := q.ArtifactBelongsToQuarantineRecord(ctx, sqlcdb.ArtifactBelongsToQuarantineRecordParams{
				OrgID: tc.OrgID,
				ID:    row.ID,
				ID_2:  *tc.QuarantineRecordID,
			})
			if bErr != nil {
				return bErr
			}
			if !belongs {
				return ErrRecordScopeMismatch
			}
		}
		art = row
		return nil
	})
	if err != nil {
		return PresignArtifactDownloadResponse{}, err
	}

	expectedPrefix := fmt.Sprintf("orgs/%s/repos/%s/", tc.OrgID.String(), art.RepoID.String())
	if !strings.HasPrefix(art.ObjectKey, expectedPrefix) {
		return PresignArtifactDownloadResponse{}, fmt.Errorf("artifact object key prefix invariant violated")
	}

	safeName := sanitizeArtifactFilename(art.Filename)
	if safeName == "" {
		safeName = "artifact.bin"
	}
	dispMode := "attachment"
	if inlineSafeImageTypes[art.ContentType] {
		dispMode = "inline"
	}
	disposition := fmt.Sprintf(`%s; filename="%s"`, dispMode, safeName)

	directive, err := presigner.PresignGet(ctx, artifacts.GetObjectInput{
		ObjectKey:          art.ObjectKey,
		ContentType:        art.ContentType,
		ContentDisposition: disposition,
	})
	if err != nil {
		if errors.Is(err, artifacts.ErrStorageUnconfigured) {
			return PresignArtifactDownloadResponse{}, ErrStorageUnconfigured
		}
		return PresignArtifactDownloadResponse{}, err
	}

	return PresignArtifactDownloadResponse{
		ArtifactID:  art.ID,
		Name:        art.Name,
		Filename:    art.Filename,
		ContentType: art.ContentType,
		SizeBytes:   art.SizeBytes,
		Download:    directive,
	}, nil
}

// GetArtifactContent fetches a bounded UTF-8 text preview (up to 128 KiB) of an allowlisted
// text/markdown/JSON artifact directly from tenant-verified object storage. Network I/O
// runs strictly outside the DB transaction and blocks HTTP redirects (Invariants #5, #12, #23).
func (s *Service) GetArtifactContent(ctx context.Context, artifactID uuid.UUID) (ArtifactContentResponse, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return ArtifactContentResponse{}, tenant.ErrMissingTenantContext
	}
	presigner := s.getArtifactPresigner()
	if artifacts.IsUnconfigured(presigner) {
		return ArtifactContentResponse{}, ErrStorageUnconfigured
	}
	if artifactID == uuid.Nil {
		return ArtifactContentResponse{}, fmt.Errorf("%w: invalid artifact id", ErrValidation)
	}

	var art sqlcdb.Artifact
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, err := q.GetArtifactByID(ctx, sqlcdb.GetArtifactByIDParams{
			OrgID: tc.OrgID,
			ID:    artifactID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !tc.AllowsRepo(row.RepoID) {
			return ErrRepoScopeMismatch
		}
		if tc.QuarantineRecordID != nil {
			belongs, bErr := q.ArtifactBelongsToQuarantineRecord(ctx, sqlcdb.ArtifactBelongsToQuarantineRecordParams{
				OrgID: tc.OrgID,
				ID:    row.ID,
				ID_2:  *tc.QuarantineRecordID,
			})
			if bErr != nil {
				return bErr
			}
			if !belongs {
				return ErrRecordScopeMismatch
			}
		}
		art = row
		return nil
	})
	if err != nil {
		return ArtifactContentResponse{}, err
	}

	expectedPrefix := fmt.Sprintf("orgs/%s/repos/%s/", tc.OrgID.String(), art.RepoID.String())
	if !strings.HasPrefix(art.ObjectKey, expectedPrefix) {
		return ArtifactContentResponse{}, fmt.Errorf("artifact object key prefix invariant violated")
	}

	if !inlineSafeTextPreviewTypes[art.ContentType] {
		return ArtifactContentResponse{}, fmt.Errorf("%w: %s", ErrArtifactPreviewUnsupported, art.ContentType)
	}

	getIn := artifacts.GetObjectInput{
		ObjectKey:   art.ObjectKey,
		ContentType: art.ContentType,
	}
	var directive artifacts.PresignedRequest
	if internalPresigner, ok := presigner.(artifacts.InternalGetPresigner); ok {
		directive, err = internalPresigner.PresignInternalGet(ctx, getIn)
	} else {
		directive, err = presigner.PresignGet(ctx, getIn)
	}
	if err != nil {
		if errors.Is(err, artifacts.ErrStorageUnconfigured) {
			return ArtifactContentResponse{}, ErrStorageUnconfigured
		}
		return ArtifactContentResponse{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, directive.URL, nil)
	if err != nil {
		return ArtifactContentResponse{}, fmt.Errorf("%w: build request", ErrArtifactUpstreamFailed)
	}

	resp, err := artifactPreviewHTTPClient.Do(req)
	if err != nil {
		// Never wrap raw *url.Error which embeds SigV4 query credentials (X-Amz-Signature).
		return ArtifactContentResponse{}, fmt.Errorf("%w: upstream storage request failed", ErrArtifactUpstreamFailed)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return ArtifactContentResponse{}, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ArtifactContentResponse{}, fmt.Errorf("%w: upstream status %d", ErrArtifactUpstreamFailed, resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxArtifactPreviewBytes+1))
	if err != nil {
		return ArtifactContentResponse{}, fmt.Errorf("%w: read body", ErrArtifactUpstreamFailed)
	}

	truncated := len(raw) > MaxArtifactPreviewBytes
	if truncated {
		raw = raw[:MaxArtifactPreviewBytes]
		// Drop any incomplete trailing multi-byte UTF-8 sequence split at the 128 KiB cap
		// so UTF-8 repair does not emit a synthetic replacement character at the boundary.
		pos := len(raw) - 1
		for pos >= 0 && len(raw)-pos <= 3 && !utf8.RuneStart(raw[pos]) {
			pos--
		}
		if pos >= 0 && len(raw)-pos <= 4 && utf8.RuneStart(raw[pos]) && !utf8.FullRune(raw[pos:]) {
			raw = raw[:pos]
		}
	}

	// Repair invalid UTF-8 BEFORE enforcing the final rune-safe 128 KiB byte cap, since
	// single invalid bytes expand to 3-byte U+FFFD replacement runes.
	repaired := strings.ToValidUTF8(string(raw), "\uFFFD")
	if len(repaired) > MaxArtifactPreviewBytes {
		truncated = true
		cut := MaxArtifactPreviewBytes
		for cut > 0 && !utf8.RuneStart(repaired[cut]) {
			cut--
		}
		repaired = repaired[:cut]
	}

	return ArtifactContentResponse{
		ArtifactID:  art.ID,
		Name:        art.Name,
		Filename:    art.Filename,
		ContentType: art.ContentType,
		SizeBytes:   art.SizeBytes,
		Content:     repaired,
		Truncated:   truncated,
	}, nil
}

func normalizeAndValidateContentType(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: content_type is required", ErrValidation)
	}
	mediaType, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid content_type %q", ErrValidation, trimmed)
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if !allowedArtifactContentTypes[mediaType] {
		return "", fmt.Errorf("%w: disallowed artifact content_type %q", ErrValidation, mediaType)
	}
	return mediaType, nil
}

func sanitizeArtifactFilename(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Normalize both POSIX and Windows separators and keep strictly the basename.
	replaced := strings.ReplaceAll(trimmed, `\`, "/")
	base := path.Base(replaced)
	if base == "." || base == "/" || base == ".." {
		return ""
	}

	var b strings.Builder
	b.Grow(len(base))
	for i := 0; i < len(base); i++ {
		c := base[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if ok {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	clean := b.String()
	for strings.Contains(clean, "..") {
		clean = strings.ReplaceAll(clean, "..", ".")
	}
	clean = strings.TrimLeft(clean, "._")
	if clean == "" {
		return ""
	}
	if len(clean) > maxArtifactFilenameLen {
		ext := path.Ext(clean)
		if len(ext) > 16 || ext == "." {
			ext = ""
		}
		keep := maxArtifactFilenameLen - len(ext)
		if keep < 1 {
			keep = maxArtifactFilenameLen
			ext = ""
		}
		stem := strings.TrimRight(clean[:keep], ".")
		if stem == "" {
			stem = "artifact"
		}
		clean = stem + ext
		for strings.Contains(clean, "..") {
			clean = strings.ReplaceAll(clean, "..", ".")
		}
	}
	clean = strings.TrimLeft(clean, "._")
	return clean
}
