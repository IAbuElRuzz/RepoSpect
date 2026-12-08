package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{{[]string{"scan", "../../testdata/suspicious", "--format", "json"}, 0}, {[]string{"scan", "../../testdata/suspicious", "--fail-on", "high"}, 1}, {[]string{"scan", "--fail-on", "invalid"}, 2}, {[]string{"image", "scan", "nginx"}, 2}, {[]string{"scan", "https://example.invalid/repo"}, 2}} {
		var out, err bytes.Buffer
		code := run(context.Background(), tc.args, &out, &err)
		if code != tc.code {
			t.Fatalf("%v: code %d: %s", tc.args, code, err.String())
		}
		if len(tc.args) > 3 && tc.args[3] == "--format" && !json.Valid(out.Bytes()) {
			t.Fatal("invalid JSON")
		}
	}
}

func TestDiagnosticRedaction(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a", 36)
	for _, args := range [][]string{{"scan", filepath.Join(t.TempDir(), secret)}, {"scan", "--timeout", secret}, {"diff", "--timeout", secret}, {"scan", "--config", filepath.Join(t.TempDir(), secret)}} {
		var out, diagnostic bytes.Buffer
		if code := run(context.Background(), args, &out, &diagnostic); code != 2 {
			t.Fatalf("expected error, got %d", code)
		}
		if strings.Contains(out.String()+diagnostic.String(), secret) {
			t.Fatal("diagnostic leaked metadata")
		}
	}
}

func TestVersionMatchesReports(t *testing.T) {
	previous := version
	version = "9.8.7-test"
	t.Cleanup(func() { version = previous })
	var out, diagnostic bytes.Buffer
	if run(context.Background(), []string{"version"}, &out, &diagnostic) != 0 || strings.TrimSpace(out.String()) != version {
		t.Fatal("version command mismatch")
	}
	root := t.TempDir()
	for _, format := range []string{"json", "sarif", "sbom"} {
		out.Reset()
		diagnostic.Reset()
		if run(context.Background(), []string{"scan", root, "--offline", "--format", format}, &out, &diagnostic) != 0 {
			t.Fatal(diagnostic.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		var got any
		switch format {
		case "json":
			got = doc["tool_version"]
		case "sarif":
			got = doc["runs"].([]any)[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)["version"]
		case "sbom":
			got = doc["metadata"].(map[string]any)["tools"].([]any)[0].(map[string]any)["version"]
		}
		if got != version {
			t.Fatalf("%s version %v != %s", format, got, version)
		}
	}
}
