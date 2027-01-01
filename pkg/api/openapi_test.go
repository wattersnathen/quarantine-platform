package api_test

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestOpenAPISpecValidAndRefsResolve(t *testing.T) {
	raw, err := os.ReadFile("openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}

	version, _ := doc["openapi"].(string)
	if !strings.HasPrefix(version, "3.1.") {
		t.Fatalf("openapi version = %q, want 3.1.x", version)
	}

	info, ok := doc["info"].(map[string]any)
	if !ok {
		t.Fatalf("openapi.yaml missing info object")
	}
	if title, _ := info["title"].(string); strings.TrimSpace(title) == "" {
		t.Fatalf("openapi.yaml info.title must be non-empty")
	}
	if ver, _ := info["version"].(string); strings.TrimSpace(ver) == "" {
		t.Fatalf("openapi.yaml info.version must be non-empty")
	}

	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatalf("openapi.yaml missing paths object")
	}
	for _, requiredPath := range []string{
		"/healthz",
		"/readyz",
		"/api/v1/ingest/runs",
		"/api/v1/quarantines",
		"/api/v1/repos/{id}/quarantine-manifest",
		"/api/v1/repos/{id}/check-runs",
	} {
		if _, exists := paths[requiredPath]; !exists {
			t.Fatalf("openapi.yaml missing required path %q", requiredPath)
		}
	}

	var checkRefs func(v any)
	checkRefs = func(v any) {
		switch node := v.(type) {
		case map[string]any:
			if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/") {
				parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
				var cur any = doc
				for _, p := range parts {
					p = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
					m, ok := cur.(map[string]any)
					if !ok {
						t.Fatalf("dangling OpenAPI $ref %q (non-object at %q)", ref, p)
					}
					next, exists := m[p]
					if !exists {
						t.Fatalf("dangling OpenAPI $ref %q (missing key %q)", ref, p)
					}
					cur = next
				}
			}
			for _, child := range node {
				checkRefs(child)
			}
		case []any:
			for _, item := range node {
				checkRefs(item)
			}
		}
	}
	checkRefs(doc)
}
