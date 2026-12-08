package reporting

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/IAbuElRuzz/RepoSpect/internal/scanner"
	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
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
