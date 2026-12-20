package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"

	"github.com/google/uuid"
)

// TestIdentity contains the raw identity fields reported by a test runner.
// The server combines these with authenticated org_id and repo_id to compute test_key.
type TestIdentity struct {
	Suite             string
	FilePath          string
	DescribeHierarchy []string
	TestTitle         string
	Variant           string
}

// NormalizeFilePath converts backslashes to forward slashes, cleans redundant
// segments, and trims leading "./" or "/".
func NormalizeFilePath(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	s = path.Clean(s)
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimPrefix(s, "/")
	if s == "." {
		return ""
	}
	return s
}

// CanonicalName formats the human-readable spec name ("describe > nested > test_title").
func CanonicalName(describeHierarchy []string, testTitle string) string {
	parts := make([]string, 0, len(describeHierarchy)+1)
	for _, seg := range describeHierarchy {
		if trimmed := strings.TrimSpace(seg); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	if title := strings.TrimSpace(testTitle); title != "" {
		parts = append(parts, title)
	}
	return strings.Join(parts, " > ")
}

// ComputeTestKey computes the server-authoritative deterministic test_key using
// unambiguous JSON array encoding over (org_id, repo_id, suite, normalized_file_path,
// describe_hierarchy, test_title, variant) so delimiters inside hierarchy segments or
// titles can never collide.
//
// Invariant #6: Clients MUST NEVER supply an authoritative test_key; always compute
// this server-side using authenticated org_id and repo_id.
func ComputeTestKey(orgID, repoID uuid.UUID, id TestIdentity) string {
	suite := strings.TrimSpace(id.Suite)
	if suite == "" {
		suite = "default"
	}
	normFile := NormalizeFilePath(id.FilePath)
	describeParts := make([]string, 0, len(id.DescribeHierarchy))
	for _, d := range id.DescribeHierarchy {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			describeParts = append(describeParts, trimmed)
		}
	}
	title := strings.TrimSpace(id.TestTitle)
	variant := strings.TrimSpace(id.Variant)

	encoded, err := json.Marshal([]any{
		orgID.String(),
		repoID.String(),
		suite,
		normFile,
		describeParts,
		title,
		variant,
	})
	if err != nil {
		// Marshaling primitive strings/string slices cannot fail.
		panic(err)
	}

	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}
