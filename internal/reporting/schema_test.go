package reporting

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IAbuElRuzz/RepoSpect/internal/scanner"
	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
	"github.com/santhosh-tekuri/jsonschema/v5"
)

func pinnedSchema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.LoadURL = func(url string) (io.ReadCloser, error) {
		return nil, fmt.Errorf("unregistered schema reference (network disabled): %s", url)
	}
	files := map[string]string{
		"https://repospect.invalid/schemas/report-1.1.schema.json":                                   "report-1.1.schema.json",
		"https://repospect.invalid/schemas/report-1.2.schema.json":                                   "report-1.2.schema.json",
		"https://repospect.invalid/schemas/report-1.3.schema.json":                                   "report-1.3.schema.json",
		"https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json": "vendor/sarif-2.1.0.json",
		"http://cyclonedx.org/schema/bom-1.5.schema.json":                                            "vendor/bom-1.5.schema.json",
		"http://cyclonedx.org/schema/spdx.schema.json":                                               "vendor/spdx.schema.json",
		"http://cyclonedx.org/schema/jsf-0.82.schema.json":                                           "vendor/jsf-0.82.schema.json",
	}
	selected := ""
	for url, file := range files {
		data, err := os.ReadFile(filepath.Join("../../schemas", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(url, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		if file == name {
			selected = url
		}
	}
	if selected == "" {
		t.Fatal("schema not pinned")
	}
	schema, err := c.Compile(selected)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestPinnedSchemaDigests(t *testing.T) {
	data, err := os.ReadFile("../../schemas/vendor/SHA256SUMS.json")
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]string
	if err := json.Unmarshal(data, &expected); err != nil {
		t.Fatal(err)
	}
	for name, want := range expected {
		raw, err := os.ReadFile(filepath.Join("../../schemas/vendor", name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != want {
			t.Fatalf("schema or license drift: %s", name)
		}
	}
}

func TestReportSchemaContracts(t *testing.T) {
	schemas := map[string]*jsonschema.Schema{"json": pinnedSchema(t, "report-1.3.schema.json"), "sarif": pinnedSchema(t, "vendor/sarif-2.1.0.json"), "sbom": pinnedSchema(t, "vendor/bom-1.5.schema.json")}
	secret := "ghp_" + strings.Repeat("a", 36)
	cases := map[string]map[string]string{
		"empty":               {},
		"failed":              {"main.go": "package main"},
		"benign":              {"main.go": "package main"},
		"partial":             {"package.json": "{invalid", "uv.lock": "unsupported"},
		"hostile":             {"odd #%" + secret + ".py": "eval(payload)", "package.json": `{"dependencies":{"same":"^1.0.0"}}`, "requirements.txt": "same==1.0.0\n"},
		"duplicate inventory": {"package.json": `{"dependencies":{"same":"1.0.0"}}`, "package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/same":{"version":"1.0.0"}}}`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for file, body := range files {
				if err := os.WriteFile(filepath.Join(root, file), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			r, err := (scanner.Engine{Options: scanner.Defaults()}).Scan(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if name == "failed" {
				r.Issue("osv", "failed", "lookup_failed", "", "Offline test failure")
			}
			for format, schema := range schemas {
				t.Run(format, func(t *testing.T) {
					var out, again bytes.Buffer
					if err := Write(&out, r, format); err != nil {
						t.Fatal(err)
					}
					if err := Write(&again, r, format); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(out.Bytes(), again.Bytes()) {
						t.Fatal("nondeterministic output")
					}
					if strings.Contains(out.String(), secret) {
						t.Fatal("secret metadata disclosed")
					}
					var value any
					if err := json.Unmarshal(out.Bytes(), &value); err != nil {
						t.Fatal(err)
					}
					if err := schema.Validate(value); err != nil {
						t.Fatalf("schema mismatch: %v", err)
					}
				})
			}
		})
	}
}

func TestSchemaRejectsInvalidContracts(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"report-1.2.schema.json", `{"schema_version":"9"}`},
		{"report-1.3.schema.json", `{"schema_version":"1.2"}`},
		{"vendor/sarif-2.1.0.json", `{"version":"2.1.0","runs":[{"results":[]}]}`},
		{"vendor/bom-1.5.schema.json", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var value any
			json.Unmarshal([]byte(tc.body), &value)
			if pinnedSchema(t, tc.name).Validate(value) == nil {
				t.Fatal("invalid contract accepted")
			}
		})
	}
}

func TestLegacyReportSchema(t *testing.T) {
	data, err := os.ReadFile("../../testdata/reports/report-1.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	if err := pinnedSchema(t, "report-1.1.schema.json").Validate(value); err != nil {
		t.Fatal(err)
	}
	if pinnedSchema(t, "report-1.2.schema.json").Validate(value) == nil {
		t.Fatal("versioned contracts conflated")
	}
	var legacy f.Report
	if err := json.Unmarshal(data, &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.FingerprintVersion != "" {
		t.Fatal("missing legacy algorithm marker must be explicitly handled")
	}
}

// The retained 1.2 report was produced by the release-candidate binary before
// scoped surface coverage; it must keep validating against its own contract only.
func TestRetained12ReportSchema(t *testing.T) {
	data, err := os.ReadFile("../../testdata/reports/report-1.2.json")
	if err != nil {
		t.Fatal(err)
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	if err := pinnedSchema(t, "report-1.2.schema.json").Validate(value); err != nil {
		t.Fatal(err)
	}
	if pinnedSchema(t, "report-1.3.schema.json").Validate(value) == nil {
		t.Fatal("versioned contracts conflated")
	}
}

func TestFingerprintCompatibilityWithLegacyFixture(t *testing.T) {
	data, err := os.ReadFile("../../testdata/reports/report-1.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var legacy f.Report
	if err := json.Unmarshal(data, &legacy); err != nil {
		t.Fatal(err)
	}
	// The legacy fixture predates hiding RS006 by default; compare the full set.
	options := scanner.Defaults()
	options.AllIndicators = true
	current, err := (scanner.Engine{Options: options}).Scan(context.Background(), "../../testdata/suspicious")
	if err != nil {
		t.Fatal(err)
	}
	old := map[string]string{}
	for _, v := range legacy.Findings {
		old[v.ID] = v.Fingerprint
	}
	// Legacy findings must keep identical IDs and fingerprints. Reporting every
	// occurrence per file (not only the first) adds exactly these occurrences.
	added := map[string]bool{"RS006 scripts/install.js:6": true}
	seen := map[string]bool{}
	for _, v := range current.Findings {
		want, legacyFinding := old[v.ID]
		if !legacyFinding {
			key := fmt.Sprintf("%s %s:%d", v.RuleID, v.Evidence[0].File, v.Evidence[0].Line)
			if !added[key] {
				t.Fatalf("unexpected new fixture finding %s; review compatibility", key)
			}
			delete(added, key)
			continue
		}
		if want != v.Fingerprint {
			t.Fatal("fingerprint or occurrence identity drift requires explicit version decision")
		}
		seen[v.ID] = true
	}
	if len(seen) != len(old) || len(added) != 0 {
		t.Fatalf("fixture finding set changed: %d/%d legacy findings, missing additions %v", len(seen), len(old), added)
	}
}

func TestJSONContractRejectsInvalidFields(t *testing.T) {
	r, err := (scanner.Engine{Options: scanner.Defaults()}).Scan(context.Background(), "../../testdata/suspicious")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Write(&out, r, "json"); err != nil {
		t.Fatal(err)
	}
	schema := pinnedSchema(t, "report-1.3.schema.json")
	for _, mutate := range []func(map[string]any){
		func(d map[string]any) { d["fingerprint_version"] = "2" },
		func(d map[string]any) { d["tool_version"] = "" },
		func(d map[string]any) { d["modules"].([]any)[0].(map[string]any)["status"] = "safe" },
		func(d map[string]any) { d["findings"].([]any)[0].(map[string]any)["evidence"] = []any{} },
		func(d map[string]any) { d["extra_field"] = true },
		func(d map[string]any) { delete(d, "surfaces_considered") },
		func(d map[string]any) { d["surfaces_unsupported"] = []any{map[string]any{"file": "x"}} },
	} {
		var d map[string]any
		if err := json.Unmarshal(out.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		mutate(d)
		if schema.Validate(d) == nil {
			t.Fatal("malformed field accepted")
		}
	}
}

// Release SBOMs describe RepoSpect distribution bytes, not inspected dependencies.
// This optional maintainer gate is enabled by packaging/release workflows.
func TestReleaseSBOMContracts(t *testing.T) {
	dir := os.Getenv("REPOSPECT_RELEASE_SBOM_DIR")
	if dir == "" {
		t.Skip("release SBOM directory not selected")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.cdx.json"))
	if err != nil || len(files) != 6 {
		t.Fatalf("expected six release SBOMs: %v, %v", files, err)
	}
	schema := pinnedSchema(t, "vendor/bom-1.5.schema.json")
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var value any
			if err := json.Unmarshal(data, &value); err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(value); err != nil {
				t.Fatal(err)
			}
		})
	}
}
