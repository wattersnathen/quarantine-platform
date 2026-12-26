package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"
)

// FileRenamePair captures a single old -> new spec file move detected by git diff --find-renames.
type FileRenamePair struct {
	OldPath string `json:"old_path"`
	NewPath string `json:"new_path"`
}

// MigrateRenamesRequest is the POST /api/v1/repos/{id}/renames request body.
type MigrateRenamesRequest struct {
	Renames      []FileRenamePair `json:"renames"`
	PathPrefixes []string         `json:"path_prefixes,omitempty"`
	CommitSHA    string           `json:"commit_sha,omitempty"`
	PRNumber     *int32           `json:"pr_number,omitempty"`
	Source       string           `json:"source,omitempty"`
}

// MigratedRenameItem represents one migrated test_specs row returned by the API.
type MigratedRenameItem struct {
	ID               uuid.UUID  `json:"id"`
	TestSpecID       uuid.UUID  `json:"test_spec_id"`
	SupersededSpecID *uuid.UUID `json:"superseded_spec_id"`
	OldFilePath      string     `json:"old_file_path"`
	NewFilePath      string     `json:"new_file_path"`
	OldTestKey       string     `json:"old_test_key"`
	NewTestKey       string     `json:"new_test_key"`
	Source           string     `json:"source"`
}

// MigrateRenamesResponse is returned by POST /api/v1/repos/{id}/renames.
type MigrateRenamesResponse struct {
	Migrated  []MigratedRenameItem `json:"migrated"`
	Skipped   []map[string]any     `json:"skipped"`
	Conflicts []map[string]any     `json:"conflicts"`
}

// MigrateRenamesConfig configures runner.MigrateRenames.
type MigrateRenamesConfig struct {
	APIURL       string
	APIKey       string
	RepoID       uuid.UUID
	WorkDir      string
	BaseRef      string
	HeadRef      string
	PathPrefixes []string
	CommitSHA    string
	PRNumber     *int32
	APITimeout   time.Duration
	HTTPClient   *http.Client
}

// MigrateRenamesResult summarizes local git rename detection and the server migration response,
// including per-batch commit receipts when a multi-batch upload fails midway.
type MigrateRenamesResult struct {
	DetectedRenames  []FileRenamePair
	CommitSHA        string
	CompletedBatches int
	TotalBatches     int
	Response         *MigrateRenamesResponse
}

// DetectGitRenames executes `git diff --name-status -M --find-renames -z <baseRef> <headRef> --`
// and parses NUL-delimited rename records safely without shell/quote escaping ambiguity.
func DetectGitRenames(ctx context.Context, workDir, baseRef, headRef string) ([]FileRenamePair, error) {
	base := strings.TrimSpace(baseRef)
	head := strings.TrimSpace(headRef)
	if base == "" {
		base = "HEAD~1"
	}
	if head == "" {
		head = "HEAD"
	}
	// Reject leading dashes to prevent git option injection (CWE-88).
	if strings.HasPrefix(base, "-") || strings.HasPrefix(head, "-") {
		return nil, fmt.Errorf("invalid git ref (must not start with '-')")
	}

	cmd := exec.CommandContext(ctx, "git", "diff", "--name-status", "-M", "--find-renames", "-z", base, head, "--")
	if strings.TrimSpace(workDir) != "" {
		cmd.Dir = workDir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git diff --find-renames failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return ParseGitDiffNameStatusZ(stdout.Bytes()), nil
}

// ParseGitDiffNameStatusZ parses the NUL-delimited output of `git diff --name-status -M -z`.
func ParseGitDiffNameStatusZ(raw []byte) []FileRenamePair {
	if len(raw) == 0 {
		return nil
	}
	tokens := bytes.Split(raw, []byte{0})
	// Drop trailing empty token produced by final NUL byte.
	if len(tokens) > 0 && len(tokens[len(tokens)-1]) == 0 {
		tokens = tokens[:len(tokens)-1]
	}

	renames := make([]FileRenamePair, 0)
	for i := 0; i < len(tokens); {
		status := strings.TrimSpace(string(tokens[i]))
		if status == "" {
			i++
			continue
		}
		code := status[0]
		switch code {
		case 'R':
			// Rename record: status, old_path, new_path
			if i+2 >= len(tokens) {
				return renames
			}
			oldPath := strings.TrimSpace(string(tokens[i+1]))
			newPath := strings.TrimSpace(string(tokens[i+2]))
			if oldPath != "" && newPath != "" && oldPath != newPath {
				renames = append(renames, FileRenamePair{
					OldPath: oldPath,
					NewPath: newPath,
				})
			}
			i += 3
		case 'C':
			// Copy record: status, old_path, new_path (not a rename; skip 3 tokens)
			i += 3
		default:
			// Standard record (A, M, D, T, U, X): status, path (skip 2 tokens)
			i += 2
		}
	}
	return renames
}

// MigrateRenames uploads file rename pairs to POST /api/v1/repos/{id}/renames.
func (c *APIClient) MigrateRenames(ctx context.Context, repoID uuid.UUID, payload MigrateRenamesRequest) (*MigrateRenamesResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal migrate renames payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/api/v1/repos/%s/renames", c.baseURL, url.PathEscape(repoID.String()))
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("build migrate renames request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "qctl/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post migrate renames: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read migrate renames response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{StatusCode: resp.StatusCode, Body: truncateSnippet(string(body), 300)}
	}

	var out MigrateRenamesResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode migrate renames response: %w", err)
	}
	return &out, nil
}

// MigrateRenames detects renamed files via git diff --find-renames and migrates matching
// server-authoritative test_key bindings on the Quarantine Platform.
func MigrateRenames(ctx context.Context, cfg MigrateRenamesConfig) (MigrateRenamesResult, error) {
	if err := ValidateSecureEndpoint(cfg.APIURL); err != nil {
		return MigrateRenamesResult{}, fmt.Errorf("api-url: %w", err)
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return MigrateRenamesResult{}, errors.New("api-key is required")
	}
	if cfg.RepoID == uuid.Nil {
		return MigrateRenamesResult{}, errors.New("repo-id is required")
	}

	renames, err := DetectGitRenames(ctx, cfg.WorkDir, cfg.BaseRef, cfg.HeadRef)
	if err != nil {
		return MigrateRenamesResult{}, err
	}

	commitSHA := strings.TrimSpace(cfg.CommitSHA)
	if commitSHA == "" {
		head := strings.TrimSpace(cfg.HeadRef)
		if head == "" {
			head = "HEAD"
		}
		if !strings.HasPrefix(head, "-") {
			cmd := exec.CommandContext(ctx, "git", "rev-parse", "--verify", head)
			if strings.TrimSpace(cfg.WorkDir) != "" {
				cmd.Dir = cfg.WorkDir
			}
			if out, revErr := cmd.Output(); revErr == nil {
				commitSHA = strings.TrimSpace(string(out))
			}
		}
	}

	res := MigrateRenamesResult{
		DetectedRenames: renames,
		CommitSHA:       commitSHA,
	}
	if len(renames) == 0 {
		return res, nil
	}

	client := NewAPIClient(cfg.APIURL, cfg.APIKey, cfg.APITimeout, cfg.HTTPClient)
	const maxPairsPerBatch = 500
	agg := &MigrateRenamesResponse{
		Migrated:  []MigratedRenameItem{},
		Skipped:   []map[string]any{},
		Conflicts: []map[string]any{},
	}
	res.Response = agg
	res.TotalBatches = (len(renames) + maxPairsPerBatch - 1) / maxPairsPerBatch
	for start := 0; start < len(renames); start += maxPairsPerBatch {
		end := start + maxPairsPerBatch
		if end > len(renames) {
			end = len(renames)
		}
		apiResp, err := client.MigrateRenames(ctx, cfg.RepoID, MigrateRenamesRequest{
			Renames:      renames[start:end],
			PathPrefixes: cfg.PathPrefixes,
			CommitSHA:    commitSHA,
			PRNumber:     cfg.PRNumber,
			Source:       "git_diff_cli",
		})
		if err != nil {
			// Preserve partial receipts committed by earlier batches in res.Response + res.CompletedBatches.
			return res, fmt.Errorf("batch %d/%d failed (%d earlier batch(es) already committed with %d migrated spec(s)): %w",
				res.CompletedBatches+1, res.TotalBatches, res.CompletedBatches, len(agg.Migrated), err)
		}
		res.CompletedBatches++
		if apiResp != nil {
			agg.Migrated = append(agg.Migrated, apiResp.Migrated...)
			agg.Skipped = append(agg.Skipped, apiResp.Skipped...)
			agg.Conflicts = append(agg.Conflicts, apiResp.Conflicts...)
		}
	}
	return res, nil
}
