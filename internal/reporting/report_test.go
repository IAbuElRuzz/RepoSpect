package reporting

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/IAbuElRuzz/RepoSpect/internal/scanner"
	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormats(t *testing.T) {
	r, err := (scanner.Engine{Options: scanner.Defaults()}).Scan(context.Background(), "../../testdata/suspicious")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "sarif", "sbom", "text", "mermaid", "dot"} {
		t.Run(format, func(t *testing.T) {
			var b bytes.Buffer
			if err := Write(&b, r, format); err != nil {
				t.Fatal(err)
			}
			if b.Len() == 0 {
				t.Fatal("empty output")
			}
			if (format == "json" || format == "sarif" || format == "sbom") && !json.Valid(b.Bytes()) {
				t.Fatal("invalid JSON")
			}
		})
	}
}

func TestMetadataRedactedAcrossFormats(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a", 36)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, secret+".js"), []byte("eval(payload)"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest := `{"scripts":{"` + secret + `":"node ` + secret + `.js"},"dependencies":{"` + secret + `":"1.0.0"}}`
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := (scanner.Engine{Options: scanner.Defaults()}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	r.Suppressions = append(r.Suppressions, f.Suppression{RuleID: "RS003", Reason: secret})
	before, _ := json.Marshal(r)
	for _, format := range []string{"text", "json", "sarif", "sbom", "mermaid", "dot"} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			if err := Write(&out, r, format); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), secret) {
				t.Fatal("metadata secret leaked")
			}
		})
	}
	after, _ := json.Marshal(r)
	if !bytes.Equal(before, after) {
		t.Fatal("reporting mutated scanner result")
	}
}

func TestSBOMInventorySemantics(t *testing.T) {
	root := t.TempDir()
	r, err := (scanner.Engine{Options: scanner.Defaults()}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	r.ToolVersion = "0.2.0-test"
	r.Components = []f.Component{{Name: "same", Version: "^1.0.0", Ecosystem: "npm"}, {Name: "same", Version: "^1.0.0", Ecosystem: "npm"}, {Name: "same", Version: "1.0.0", Ecosystem: "PyPI"}}
	r.Issue("dependencies", "partial", "unsupported_lockfile", "uv.lock", "Unsupported dependency lockfile")
	var out bytes.Buffer
	if err := Write(&out, r, "sbom"); err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Ref        string                         `json:"bom-ref"`
			Version    string                         `json:"version"`
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
		Metadata struct {
			Tools      []struct{ Version string }
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(out.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	if len(bom.Components) != 2 || bom.Components[0].Ref == bom.Components[1].Ref {
		t.Fatal("inventory identity/deduplication failed")
	}
	for _, c := range bom.Components {
		if c.Version != "" {
			t.Fatal("unresolved inventory exported as installed version")
		}
	}
	props := map[string]string{}
	for _, p := range bom.Metadata.Properties {
		props[p.Name] = p.Value
	}
	if props["repospect:complete"] != "false" || !strings.Contains(props["repospect:modules"], "unsupported_lockfile") || !strings.Contains(props["repospect:coverage"], "Python") {
		t.Fatal("coverage not preserved")
	}
	if len(bom.Metadata.Tools) != 1 || bom.Metadata.Tools[0].Version != r.ToolVersion {
		t.Fatal("tool version lost")
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }
func TestAllRenderersPropagateWriteFailure(t *testing.T) {
	r, err := (scanner.Engine{Options: scanner.Defaults()}).Scan(context.Background(), "../../testdata/suspicious")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "sarif", "sbom", "text", "mermaid", "dot"} {
		for _, w := range []io.Writer{failedWriter{}, shortWriter{}} {
			if err := Write(w, r, format); err == nil {
				t.Fatalf("%s swallowed a write error", format)
			}
		}
	}
}
func TestMissingEvidenceDoesNotPanic(t *testing.T) {
	r := f.Report{Findings: []f.Finding{{ID: "inert"}}}
	for _, format := range []string{"json", "sarif", "sbom", "text", "mermaid", "dot"} {
		var out bytes.Buffer
		if Write(&out, r, format) == nil || out.Len() != 0 {
			t.Fatal("invalid finding emitted")
		}
	}
}
