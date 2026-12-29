package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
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

func TestScanPathDelimiterAndFlagOrdering(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "-review"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "ordinary Ω folder"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "unrelated.txt"), []byte("benign text"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	for _, tc := range []struct {
		name      string
		args      []string
		wantFiles int
	}{
		{"dash path after delimiter", []string{"scan", "--offline", "--format", "json", "--", "-review"}, 0},
		{"flags before path", []string{"scan", "--offline", "--format=json", "ordinary Ω folder"}, 0},
		{"flags after path", []string{"scan", "ordinary Ω folder", "--format", "json", "--offline"}, 0},
		{"default path", []string{"scan", "--format", "json", "--offline"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			code := run(context.Background(), tc.args, &out, &diagnostic)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, diagnostic.String())
			}
			var report struct {
				Files int `json:"files"`
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.Files != tc.wantFiles {
				t.Fatalf("scanned %d files, want %d", report.Files, tc.wantFiles)
			}
		})
	}
}

func TestCLIHelpIsSuccessfulAndComplete(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"help", "scan"}, {"scan", "--help"}, {"trace", "--help"}, {"deps", "--help"}, {"infra", "scan", "--help"}, {"diff", "--help"}} {
		var out, diagnostic bytes.Buffer
		if code := run(context.Background(), args, &out, &diagnostic); code != 0 {
			t.Fatalf("%v returned %d: %s", args, code, diagnostic.String())
		}
		if out.Len() == 0 || diagnostic.Len() != 0 {
			t.Fatalf("%v wrote help to wrong stream: stdout=%q stderr=%q", args, out.String(), diagnostic.String())
		}
	}
	var out, diagnostic bytes.Buffer
	if code := run(context.Background(), []string{"--help"}, &out, &diagnostic); code != 0 {
		t.Fatal(code)
	}
	for _, command := range []string{"diff", "version", "image", "explain"} {
		if !strings.Contains(out.String(), command) {
			t.Fatalf("top-level help omits %q", command)
		}
	}
}

func TestScanArgumentErrors(t *testing.T) {
	for _, args := range [][]string{
		{"scan", "--format"},
		{"scan", "--timeout", "--offline"},
		{"scan", "one", "two"},
		{"scan", "--", "one", "two"},
		{"scan", "--unknown"},
	} {
		var out, diagnostic bytes.Buffer
		if code := run(context.Background(), args, &out, &diagnostic); code != 2 {
			t.Errorf("%v returned %d, want 2; %s", args, code, diagnostic.String())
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

func TestHelpFormsShowUsageWithoutScanning(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-h"}, "Usage: repospect <command>"},
		{[]string{"infra", "--help"}, "Usage: repospect infra scan [path] [flags]"},
		{[]string{"secrets", "-h"}, "Usage: repospect secrets scan [path] [flags]"},
		{[]string{"help", "cicd"}, "Usage: repospect cicd scan [path] [flags]"},
		{[]string{"help", "agents", "scan"}, "Usage: repospect agents scan [path] [flags]"},
		{[]string{"help", "scan", "--"}, "Usage: repospect scan [path] [flags]"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			if code := run(context.Background(), tc.args, &out, &diagnostic); code != 0 {
				t.Fatalf("exit %d: %s", code, diagnostic.String())
			}
			if !strings.Contains(out.String(), tc.want) || diagnostic.Len() != 0 {
				t.Fatalf("stdout=%q stderr=%q, want usage %q", out.String(), diagnostic.String(), tc.want)
			}
		})
	}
}

func TestTopLevelHelpListsFlagsAndSeverities(t *testing.T) {
	var out, diagnostic bytes.Buffer
	run(context.Background(), []string{"--help"}, &out, &diagnostic)
	for _, want := range []string{"--no-color", "info|low|medium|high|critical"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("top-level help omits %q", want)
		}
	}
}

func TestSingleDashValueFlagsKeepTheirValues(t *testing.T) {
	var out, diagnostic bytes.Buffer
	args := []string{"scan", "-format", "json", "-timeout", "20s", "-offline", t.TempDir()}
	if code := run(context.Background(), args, &out, &diagnostic); code != 0 {
		t.Fatalf("exit %d: %s", code, diagnostic.String())
	}
	if !json.Valid(out.Bytes()) {
		t.Fatalf("stdout is not JSON: %q", out.String())
	}
}
