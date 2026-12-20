package findings

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactionCopyAndIdentity(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a", 36)
	r := Report{Findings: []Finding{{ID: "opaque-id", Fingerprint: "opaque-fingerprint", Evidence: []Evidence{{File: secret}}, Limitations: []string{secret}}}, Graph: Graph{Nodes: []Node{{ID: "node-1", Label: secret}}, Edges: []Edge{{From: "node-1", To: "node-1", Evidence: Evidence{File: secret}}}}, Components: []Component{{Name: secret}}, Modules: []ModuleCoverage{{Module: "trace", Issues: []CoverageIssue{{Description: secret}}}}, Suppressions: []Suppression{{RuleID: "RS003", Reason: secret}}, Coverage: []string{secret}, Limitations: []string{secret}}
	before, _ := json.Marshal(r)
	redacted := r.Redacted()
	after, _ := json.Marshal(r)
	encoded, _ := json.Marshal(redacted)
	if string(before) != string(after) {
		t.Fatal("output redaction mutated analysis")
	}
	if strings.Contains(string(encoded), secret) {
		t.Fatal("metadata secret leaked")
	}
	if redacted.Findings[0].ID != "opaque-id" || redacted.Findings[0].Fingerprint != "opaque-fingerprint" || redacted.Graph.Edges[0].From != redacted.Graph.Nodes[0].ID {
		t.Fatal("identity changed")
	}
}
func TestRedactText(t *testing.T) {
	for _, s := range []string{"AKIAABCDEFGHIJKLMNOP", "ghp_" + strings.Repeat("a", 36), "github_pat_" + strings.Repeat("a", 40), "https://user:password@example.invalid/", "https://example.invalid/?token=canary&ok=1", "-----BEGIN PRIVATE KEY-----\ncanary\n-----END PRIVATE KEY-----"} {
		got := RedactText(s)
		if got == s || strings.Contains(got, "canary") || RedactText(got) != got {
			t.Fatalf("redaction failure: %q", got)
		}
	}
	if RedactText("src/benign.go") != "src/benign.go" {
		t.Fatal("benign metadata changed")
	}
}

func TestUnsupportedSurfacesRedacted(t *testing.T) {
	secret := "ghp_" + strings.Repeat("b", 36)
	r := Report{SurfacesUnsupported: []UnsupportedSurface{{File: ".husky/" + secret, Surface: "git hooks (husky)", Description: "d"}}}
	out := r.Redacted()
	if strings.Contains(out.SurfacesUnsupported[0].File, secret) || !strings.Contains(r.SurfacesUnsupported[0].File, secret) {
		t.Fatalf("redaction must apply to an independent copy: %q", out.SurfacesUnsupported[0].File)
	}
}
