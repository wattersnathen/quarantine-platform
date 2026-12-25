package artifacts

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestValidateEndpointURL(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		allowLoop bool
		wantErr   bool
	}{
		{name: "https r2 endpoint", raw: "https://acct.r2.cloudflarestorage.com", allowLoop: false, wantErr: false},
		{name: "https s3 endpoint", raw: "https://s3.us-east-1.amazonaws.com", allowLoop: false, wantErr: false},
		{name: "http remote rejected even with loopback flag", raw: "http://s3.example.com", allowLoop: true, wantErr: true},
		{name: "http loopback rejected by default", raw: "http://127.0.0.1:9000", allowLoop: false, wantErr: true},
		{name: "http loopback allowed when explicitly enabled", raw: "http://127.0.0.1:9000", allowLoop: true, wantErr: false},
		{name: "http localhost allowed when explicitly enabled", raw: "http://localhost:9000", allowLoop: true, wantErr: false},
		{name: "embedded credentials rejected", raw: "https://user:pass@s3.example.com", allowLoop: false, wantErr: true},
		{name: "query rejected", raw: "https://s3.example.com?foo=bar", allowLoop: false, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateEndpointURL(tc.raw, tc.allowLoop)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateEndpointURL(%q, %v) err=%v, wantErr=%v", tc.raw, tc.allowLoop, err, tc.wantErr)
			}
		})
	}
}

func TestS3PresignerPutAndGetRoundTripVerification(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	p, err := NewS3Presigner(S3Config{
		Endpoint:        "https://acct123.r2.cloudflarestorage.com",
		Bucket:          "quarantine-artifacts",
		Region:          "auto",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "super-secret-r2-key",
		ForcePathStyle:  true,
		PutTTL:          10 * time.Minute,
		GetTTL:          5 * time.Minute,
		Now:             func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewS3Presigner: %v", err)
	}

	key := "orgs/11111111-1111-1111-1111-111111111111/repos/22222222-2222-2222-2222-222222222222/runs/pending/2026-12-24/abc/trace.zip"
	putReq, err := p.PresignPut(context.Background(), PutObjectInput{
		ObjectKey:   key,
		ContentType: "application/zip",
		SizeBytes:   4096,
	})
	if err != nil {
		t.Fatalf("PresignPut: %v", err)
	}
	if !strings.HasPrefix(putReq.URL, "https://acct123.r2.cloudflarestorage.com/quarantine-artifacts/"+key+"?") {
		t.Fatalf("unexpected PUT URL: %s", putReq.URL)
	}

	hdrs := http.Header{}
	for k, v := range putReq.Headers {
		hdrs.Set(k, v)
	}
	if err := VerifyPresignedURL(http.MethodPut, putReq.URL, hdrs, "auto", "AKIAEXAMPLE", "super-secret-r2-key", fixedNow.Add(1*time.Minute)); err != nil {
		t.Fatalf("VerifyPresignedURL(PUT) failed: %v", err)
	}

	// Tampering Content-Type must fail SigV4 verification.
	tampered := hdrs.Clone()
	tampered.Set("Content-Type", "text/html")
	if err := VerifyPresignedURL(http.MethodPut, putReq.URL, tampered, "auto", "AKIAEXAMPLE", "super-secret-r2-key", fixedNow.Add(1*time.Minute)); err == nil {
		t.Fatalf("expected SigV4 verification to fail when Content-Type is tampered")
	}

	// Expired PUT URL must fail verification.
	if err := VerifyPresignedURL(http.MethodPut, putReq.URL, hdrs, "auto", "AKIAEXAMPLE", "super-secret-r2-key", fixedNow.Add(11*time.Minute)); err == nil {
		t.Fatalf("expected SigV4 verification to fail after TTL expiry")
	}

	// GET presign with response-content-disposition and response-content-type.
	getReq, err := p.PresignGet(context.Background(), GetObjectInput{
		ObjectKey:          key,
		ContentType:        "application/zip",
		ContentDisposition: `attachment; filename="trace.zip"`,
	})
	if err != nil {
		t.Fatalf("PresignGet: %v", err)
	}
	if err := VerifyPresignedURL(http.MethodGet, getReq.URL, http.Header{}, "auto", "AKIAEXAMPLE", "super-secret-r2-key", fixedNow.Add(1*time.Minute)); err != nil {
		t.Fatalf("VerifyPresignedURL(GET) failed: %v", err)
	}
}

func TestS3PresignerRejectsNonTenantObjectKey(t *testing.T) {
	p, err := NewS3Presigner(S3Config{
		Endpoint:        "https://s3.us-east-1.amazonaws.com",
		Bucket:          "quarantine-artifacts",
		Region:          "us-east-1",
		AccessKeyID:     "AKIA",
		SecretAccessKey: "secret",
		ForcePathStyle:  true,
	})
	if err != nil {
		t.Fatalf("NewS3Presigner: %v", err)
	}

	for _, badKey := range []string{
		"unprefixed/trace.zip",
		"orgs/../escape/trace.zip",
		"orgs/org1/repos/repo1/bad\\path.zip",
	} {
		if _, err := p.PresignPut(context.Background(), PutObjectInput{
			ObjectKey:   badKey,
			ContentType: "application/zip",
			SizeBytes:   123,
		}); err == nil {
			t.Fatalf("expected PresignPut to reject invalid key %q", badKey)
		}
	}
}

func TestUnconfiguredPresignerFailsClosed(t *testing.T) {
	var p Presigner = UnconfiguredPresigner{}
	if !IsUnconfigured(p) || !IsUnconfigured(nil) {
		t.Fatalf("expected IsUnconfigured to return true for nil and UnconfiguredPresigner")
	}
	if _, err := p.PresignPut(context.Background(), PutObjectInput{}); err != ErrStorageUnconfigured {
		t.Fatalf("expected ErrStorageUnconfigured, got %v", err)
	}
	if _, err := p.PresignGet(context.Background(), GetObjectInput{}); err != ErrStorageUnconfigured {
		t.Fatalf("expected ErrStorageUnconfigured, got %v", err)
	}
}

func TestS3PresignerHostNormalizationAndBucketValidation(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	// Explicit :443 default port and uppercase host MUST normalize so SigV4 Host matches browsers/WHATWG URL.
	p, err := NewS3Presigner(S3Config{
		Endpoint:        "HTTPS://S3.US-EAST-1.AMAZONAWS.COM:443",
		Bucket:          "quarantine-artifacts",
		Region:          "us-east-1",
		AccessKeyID:     "AKIA",
		SecretAccessKey: "secret",
		ForcePathStyle:  true,
		Now:             func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewS3Presigner: %v", err)
	}
	putReq, err := p.PresignPut(context.Background(), PutObjectInput{
		ObjectKey:   "orgs/o1/repos/r1/runs/pending/a/trace.zip",
		ContentType: "application/zip",
		SizeBytes:   512,
	})
	if err != nil {
		t.Fatalf("PresignPut: %v", err)
	}
	if !strings.HasPrefix(putReq.URL, "https://s3.us-east-1.amazonaws.com/quarantine-artifacts/") {
		t.Fatalf("expected normalized lowercase host without :443, got %s", putReq.URL)
	}

	// Reject virtual-hosted style with IP-literal endpoint.
	if _, err := NewS3Presigner(S3Config{
		Endpoint:              "http://127.0.0.1:9000",
		Bucket:                "quarantine-artifacts",
		AccessKeyID:           "AKIA",
		SecretAccessKey:       "secret",
		ForcePathStyle:        false,
		AllowInsecureLoopback: true,
	}); err == nil {
		t.Fatalf("expected virtual-hosted style with IP literal to fail")
	}

	// Reject malformed bucket names with leading/trailing/consecutive dots.
	for _, badBucket := range []string{"...", ".bucket", "bucket.", "my..bucket"} {
		if _, err := NewS3Presigner(S3Config{
			Endpoint:        "https://s3.us-east-1.amazonaws.com",
			Bucket:          badBucket,
			AccessKeyID:     "AKIA",
			SecretAccessKey: "secret",
			ForcePathStyle:  true,
		}); err == nil {
			t.Fatalf("expected bucket name %q to be rejected", badBucket)
		}
	}
}
