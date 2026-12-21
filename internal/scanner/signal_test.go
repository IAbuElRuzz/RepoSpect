package scanner

import (
	"context"
	"testing"

	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
)

func scanFiles(t *testing.T, o Options, files map[string]string) f.Report {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		put(t, root, name, body)
	}
	r, err := (Engine{o}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func countRule(r f.Report, id string) int {
	n := 0
	for _, v := range r.Findings {
		if v.RuleID == id {
			n++
		}
	}
	return n
}

// B1: every occurrence of a rule in a file is reported, not only the first.
func TestEveryMatchInFileReported(t *testing.T) {
	r := scanFiles(t, Defaults(), map[string]string{"x.py": "eval(a)\nprint(1)\neval(b)\n"})
	if got := countRule(r, "RS003"); got != 2 {
		t.Fatalf("RS003 findings = %d, want 2", got)
	}
}

// B1: a pathological file cannot produce unbounded findings; the cap is visible in coverage.
func TestPerFileMatchBudget(t *testing.T) {
	body := ""
	for i := 0; i < maxMatchesPerRuleFile+10; i++ {
		body += "eval(x)\n"
	}
	r := scanFiles(t, Defaults(), map[string]string{"x.py": body})
	if got := countRule(r, "RS003"); got != maxMatchesPerRuleFile {
		t.Fatalf("RS003 findings = %d, want cap %d", got, maxMatchesPerRuleFile)
	}
	if r.Complete {
		t.Fatal("capped matches must mark coverage partial")
	}
}

// B5: bare URL references are hidden by default but still feed correlation.
func TestNetworkReferencesHiddenByDefault(t *testing.T) {
	files := map[string]string{"README.md": "see https://example.invalid/docs\n"}
	if got := countRule(scanFiles(t, Defaults(), files), "RS006"); got != 0 {
		t.Fatalf("RS006 shown by default: %d", got)
	}
	o := Defaults()
	o.AllIndicators = true
	if got := countRule(scanFiles(t, o, files), "RS006"); got != 1 {
		t.Fatalf("RS006 with AllIndicators = %d, want 1", got)
	}
}

func TestFixtureCorrelationSurvivesHiddenNetworkRule(t *testing.T) {
	r, err := (Engine{Defaults()}).Scan(context.Background(), "../../testdata/suspicious")
	if err != nil {
		t.Fatal(err)
	}
	if countRule(r, "RS200") != 1 || countRule(r, "RS006") != 0 {
		t.Fatalf("RS200=%d RS006=%d", countRule(r, "RS200"), countRule(r, "RS006"))
	}
	for _, n := range r.Graph.Nodes {
		if n.Kind == "indicator" && n.Label == "Network destination reference" {
			t.Fatal("hidden indicator still present in graph")
		}
	}
}

// B2: workflow interpolation is only flagged where it can reach a shell.
func TestWorkflowInterpolationContext(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"env mapping", "    env:\n      TITLE: ${{ github.event.issue.title }}\n", false},
		{"numeric field in run", "    run: gh issue view ${{ github.event.issue.number }}\n", false},
		{"if condition", "    if: ${{ github.event.pull_request.draft == false }}\n", false},
		{"run inline", "    run: echo \"${{ github.event.issue.title }}\"\n", true},
		{"run block line", "    run: |\n      echo \"${{ github.event.comment.body }}\"\n", true},
		{"pull_request_target", "on: pull_request_target\n", true},
		{"write-all", "permissions: write-all\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scanFiles(t, Defaults(), map[string]string{".github/workflows/w.yml": tc.body})
			if got := countRule(r, "RS009") > 0; got != tc.want {
				t.Fatalf("RS009 found=%t want=%t", got, tc.want)
			}
		})
	}
}

// A hidden indicator reaching its per-file cap does not change listed results.
func TestHiddenIndicatorBudgetKeepsCoverageComplete(t *testing.T) {
	body := ""
	for i := 0; i < maxMatchesPerRuleFile+5; i++ {
		body += "https://example.invalid/page\n"
	}
	if r := scanFiles(t, Defaults(), map[string]string{"README.md": body}); !r.Complete {
		t.Fatalf("hidden RS006 budget marked coverage partial: %+v", r.Modules)
	}
}
