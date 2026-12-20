package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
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

func TestAllIndicatorsFlag(t *testing.T) {
	count := func(args ...string) int {
		var out, diagnostic bytes.Buffer
		if code := run(context.Background(), append([]string{"scan", "../../testdata/suspicious", "--format", "json"}, args...), &out, &diagnostic); code != 0 {
			t.Fatalf("code %d: %s", code, diagnostic.String())
		}
		var report struct {
			Findings []struct {
				RuleID string `json:"rule_id"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, v := range report.Findings {
			if v.RuleID == "RS006" {
				n++
			}
		}
		return n
	}
	if count() != 0 || count("--all-indicators") != 2 {
		t.Fatalf("RS006 default=%d all=%d", count(), count("--all-indicators"))
	}
}

func TestAcquisitionNotesMarkPartialCoverage(t *testing.T) {
	report := f.Report{Complete: true}
	recordAcquisitionNotes(&report, []string{"Skipped archive link or special file: link"})
	if report.Complete {
		t.Fatal("skipped archive entries must mark coverage partial")
	}
	m := report.Module("discovery")
	if m.Status != "partial" || len(m.Issues) != 1 || m.Issues[0].Code != "acquisition_skipped" {
		t.Fatalf("discovery module: %+v", m)
	}
}

// --timeout bounds analysis; slow downloads have their own client bounds.
func TestTimeoutExcludesAcquisition(t *testing.T) {
	previous := fetchSnapshot
	t.Cleanup(func() { fetchSnapshot = previous })
	fetchSnapshot = func(ctx context.Context, _ string) (string, []string, func(), error) {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-ctx.Done():
			return "", nil, nil, ctx.Err()
		}
		return "../../testdata/suspicious", nil, func() {}, nil
	}
	var out, diagnostic bytes.Buffer
	code := run(context.Background(), []string{"scan", "https://github.com/example/repo", "--timeout", "100ms", "--format", "json"}, &out, &diagnostic)
	if code != 0 {
		t.Fatalf("code %d: %s", code, diagnostic.String())
	}
}

// check is the primary verb: identical analysis to scan, documented first.
func TestCheckCommand(t *testing.T) {
	var checkOut, scanOut, diagnostic bytes.Buffer
	if code := run(context.Background(), []string{"check", "../../testdata/suspicious", "--format", "json"}, &checkOut, &diagnostic); code != 0 {
		t.Fatalf("check exit %d: %s", code, diagnostic.String())
	}
	run(context.Background(), []string{"scan", "../../testdata/suspicious", "--format", "json"}, &scanOut, &diagnostic)
	if !bytes.Equal(checkOut.Bytes(), scanOut.Bytes()) {
		t.Fatal("check and scan reports differ")
	}
	var help bytes.Buffer
	run(context.Background(), []string{"--help"}, &help, &diagnostic)
	if !strings.Contains(help.String(), "Usage: repospect check [path|github-url] [flags]") {
		t.Fatalf("help does not lead with check:\n%s", help.String())
	}
}
