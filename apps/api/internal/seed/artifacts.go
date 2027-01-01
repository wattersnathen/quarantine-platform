package seed

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

func defaultArtifactUploadHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type sampleArtifactPayload struct {
	Name        string
	Filename    string
	ContentType string
	Data        []byte
}

// buildDriftSampleArtifacts generates realistic, valid binary payloads (PNG screenshot,
// Playwright error-context.md ARIA/DOM snapshot, and trace.zip archive) using Go stdlib only.
func buildDriftSampleArtifacts(specTitle, locator, errorMsg string) ([]sampleArtifactPayload, error) {
	pngBytes, err := generateSampleScreenshotPNG()
	if err != nil {
		return nil, fmt.Errorf("generate sample png: %w", err)
	}
	mdBytes := []byte(generateSampleErrorContextMD(specTitle, locator, errorMsg))
	zipBytes, err := generateSampleTraceZIP(specTitle, locator, errorMsg)
	if err != nil {
		return nil, fmt.Errorf("generate sample trace zip: %w", err)
	}
	return []sampleArtifactPayload{
		{
			Name:        "screenshot",
			Filename:    "failure-screenshot.png",
			ContentType: "image/png",
			Data:        pngBytes,
		},
		{
			Name:        "error-context",
			Filename:    "error-context.md",
			ContentType: "text/markdown",
			Data:        mdBytes,
		},
		{
			Name:        "trace",
			Filename:    "trace.zip",
			ContentType: "application/zip",
			Data:        zipBytes,
		},
	}, nil
}

// generateSampleScreenshotPNG renders a crisp 640x360 PNG mockup representing a Playwright
// browser failure capture (dark header bar, red alert banner, and highlighted target element).
func generateSampleScreenshotPNG() ([]byte, error) {
	const w, h = 640, 360
	img := image.NewRGBA(image.Rect(0, 0, w, h))

	// Light neutral page background
	draw.Draw(img, img.Bounds(), &image.Uniform{color.RGBA{R: 248, G: 250, B: 252, A: 255}}, image.Point{}, draw.Src)
	// Browser chrome top bar
	draw.Draw(img, image.Rect(0, 0, w, 36), &image.Uniform{color.RGBA{R: 24, G: 24, B: 27, A: 255}}, image.Point{}, draw.Src)
	// Traffic light dots
	draw.Draw(img, image.Rect(14, 13, 24, 23), &image.Uniform{color.RGBA{R: 239, G: 68, B: 68, A: 255}}, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(30, 13, 40, 23), &image.Uniform{color.RGBA{R: 245, G: 158, B: 11, A: 255}}, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(46, 13, 56, 23), &image.Uniform{color.RGBA{R: 34, G: 197, B: 94, A: 255}}, image.Point{}, draw.Src)
	// URL pill
	draw.Draw(img, image.Rect(80, 9, 520, 27), &image.Uniform{color.RGBA{R: 39, G: 39, B: 42, A: 255}}, image.Point{}, draw.Src)

	// Main checkout card surface
	draw.Draw(img, image.Rect(40, 60, 600, 320), &image.Uniform{color.RGBA{R: 255, G: 255, B: 255, A: 255}}, image.Point{}, draw.Src)
	// Card border (top/bottom/left/right)
	borderCol := &image.Uniform{color.RGBA{R: 228, G: 228, B: 231, A: 255}}
	draw.Draw(img, image.Rect(40, 60, 600, 62), borderCol, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(40, 318, 600, 320), borderCol, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(40, 60, 42, 320), borderCol, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(598, 60, 600, 320), borderCol, image.Point{}, draw.Src)

	// Red error banner inside card (simulating HTTP 500 / failed assertion banner)
	draw.Draw(img, image.Rect(64, 84, 576, 136), &image.Uniform{color.RGBA{R: 254, G: 226, B: 226, A: 255}}, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(64, 84, 70, 136), &image.Uniform{color.RGBA{R: 220, G: 38, B: 38, A: 255}}, image.Point{}, draw.Src)

	// Skeleton form rows
	skeletonCol := &image.Uniform{color.RGBA{R: 228, G: 228, B: 231, A: 255}}
	draw.Draw(img, image.Rect(64, 158, 360, 174), skeletonCol, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(64, 190, 576, 224), &image.Uniform{color.RGBA{R: 244, G: 244, B: 245, A: 255}}, image.Point{}, draw.Src)

	// Highlighted failing button locator outline in crimson
	draw.Draw(img, image.Rect(64, 248, 250, 290), &image.Uniform{color.RGBA{R: 220, G: 38, B: 38, A: 255}}, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(67, 251, 247, 287), &image.Uniform{color.RGBA{R: 79, G: 70, B: 229, A: 255}}, image.Point{}, draw.Src)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func generateSampleErrorContextMD(specTitle, locator, errorMsg string) string {
	return fmt.Sprintf(`# Test info

- Name: %s
- Failed Locator: %s

# Error details

`+"```"+`
%s
`+"```"+`

# Page snapshot

`+"```yaml"+`
- document:
  - banner:
    - link "Acme Storefront" [ref=e1]
    - navigation "Primary":
      - link "Catalog" [ref=e2]
      - link "Cart (2)" [ref=e3]
  - main:
    - heading "Checkout Summary" [level=1] [ref=e4]
    - alert "Payment gateway returned HTTP 502 Bad Gateway (request_id=req_seed_94a1)" [ref=e5]
    - region "Order Totals":
      - text "Subtotal: $149.00"
      - text "Tax: $12.29"
      - text "Total: $161.29"
    - button "Confirm & Pay" [disabled] [ref=e6]
  - contentinfo:
    - text "Seeded Playwright DOM/ARIA snapshot for local Drift Workbench inspection"
`+"```"+`
`, specTitle, locator, errorMsg)
}

func generateSampleTraceZIP(specTitle, locator, errorMsg string) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	entries := map[string]string{
		"trace.trace": fmt.Sprintf(
			"{\"type\":\"context-options\",\"version\":6,\"browserName\":\"chromium\",\"title\":%q}\n"+
				"{\"type\":\"before\",\"callId\":\"call@1\",\"apiName\":\"locator.click\",\"params\":{\"selector\":%q}}\n"+
				"{\"type\":\"after\",\"callId\":\"call@1\",\"error\":{\"message\":%q}}\n",
			specTitle, locator, errorMsg,
		),
		"trace.network": "{\"type\":\"resource-snapshot\",\"snapshot\":{\"request\":{\"method\":\"POST\",\"url\":\"https://storefront.example.test/api/checkout\"},\"response\":{\"status\":502}}}\n",
	}
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(content)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// uploadSampleArtifacts presigns and uploads each payload to the configured S3/MinIO bucket
// strictly outside any DB transaction, returning AttachmentRefs ready to attach via IngestRun.
// Returns (nil, 0, nil) if storage is unconfigured/unreachable and requireArtifacts is false.
func uploadSampleArtifacts(
	ctx context.Context,
	svc *quarantine.Service,
	presigner artifacts.Presigner,
	httpClient *http.Client,
	repoID uuid.UUID,
	payloads []sampleArtifactPayload,
	requireArtifacts bool,
	logger *slog.Logger,
) ([]report.AttachmentRef, int, error) {
	if artifacts.IsUnconfigured(presigner) {
		if requireArtifacts {
			return nil, 0, artifacts.ErrStorageUnconfigured
		}
		return nil, 0, nil
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	refs := make([]report.AttachmentRef, 0, len(payloads))
	uploaded := 0
	for _, p := range payloads {
		sum := sha256.Sum256(p.Data)
		shaHex := hex.EncodeToString(sum[:])

		presigned, err := svc.PresignArtifactUpload(ctx, quarantine.PresignArtifactUploadInput{
			RepoID:      repoID,
			Name:        p.Name,
			Filename:    p.Filename,
			ContentType: p.ContentType,
			SizeBytes:   int64(len(p.Data)),
			SHA256Hex:   shaHex,
		})
		if err != nil {
			if !requireArtifacts {
				logger.Warn("skipping sample artifact upload (presign failed)", "filename", p.Filename, "error", err)
				return refs, uploaded, nil
			}
			return nil, 0, fmt.Errorf("presign artifact %s: %w", p.Filename, err)
		}

		req, err := http.NewRequestWithContext(ctx, presigned.Upload.Method, presigned.Upload.URL, bytes.NewReader(p.Data))
		if err != nil {
			if !requireArtifacts {
				logger.Warn("skipping sample artifact upload (request build failed)", "filename", p.Filename, "error", err)
				return refs, uploaded, nil
			}
			return nil, 0, fmt.Errorf("build artifact PUT %s: %w", p.Filename, err)
		}
		for k, v := range presigned.Upload.Headers {
			req.Header.Set(k, v)
		}
		req.ContentLength = int64(len(p.Data))

		resp, err := httpClient.Do(req)
		if err != nil {
			if !requireArtifacts {
				logger.Warn("skipping sample artifact upload (S3/MinIO unreachable)", "filename", p.Filename)
				return refs, uploaded, nil
			}
			return nil, 0, fmt.Errorf("upload artifact %s to S3/MinIO: %w", p.Filename, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if !requireArtifacts {
				logger.Warn("skipping sample artifact upload (non-2xx S3/MinIO response)", "filename", p.Filename, "status_code", resp.StatusCode)
				return refs, uploaded, nil
			}
			return nil, 0, fmt.Errorf("upload artifact %s failed with HTTP %d", p.Filename, resp.StatusCode)
		}

		uploaded++
		refs = append(refs, report.AttachmentRef{
			ArtifactID:  presigned.ArtifactID.String(),
			Name:        p.Name,
			Filename:    p.Filename,
			ContentType: p.ContentType,
			SizeBytes:   int64(len(p.Data)),
		})
	}
	return refs, uploaded, nil
}
