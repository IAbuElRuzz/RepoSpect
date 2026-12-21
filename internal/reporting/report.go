package reporting

import (
	"encoding/json"
	"fmt"
	"github.com/IAbuElRuzz/RepoSpect/internal/scanner"
	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
	"io"
	"net/url"
	"sort"
	"strings"
)

type Reporter interface {
	Write(io.Writer, f.Report) error
}

// checkedWriter retains the first output failure, including a short write.
// Every renderer must surface failures instead of reporting a successful scan.
type checkedWriter struct {
	target io.Writer
	err    error
}

func (w *checkedWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.target.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}

func Write(w io.Writer, r f.Report, format string) (err error) {
	output := &checkedWriter{target: w}
	w = output
	defer func() {
		if err == nil {
			err = output.err
		}
	}()
	for _, finding := range r.Findings {
		if len(finding.Evidence) == 0 {
			return fmt.Errorf("finding lacks source evidence")
		}
		for _, e := range finding.Evidence {
			if e.Line < 1 || e.Column < 1 || e.EndLine < e.Line || (e.EndLine == e.Line && e.EndColumn < e.Column) {
				return fmt.Errorf("finding has invalid source range")
			}
		}
	}

	componentRefs := make([]string, len(r.Components))
	for i, c := range r.Components {
		componentRefs[i] = "component-" + f.Hash(c.Ecosystem, c.Name, c.Version)
	}
	r = r.Redacted()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	switch format {
	case "json":
		return enc.Encode(r)
	case "sarif":
		results := []any{}
		for _, v := range r.Findings {
			level := "warning"
			if f.Rank(v.Severity) <= 1 {
				level = "note"
			}
			if f.Rank(v.Severity) >= 3 {
				level = "error"
			}
			ev := v.Evidence[0]
			results = append(results, map[string]any{"ruleId": v.RuleID, "level": level, "message": map[string]string{"text": v.Description}, "partialFingerprints": map[string]string{"repospect/v" + r.FingerprintVersion: v.Fingerprint}, "locations": []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": (&url.URL{Path: ev.File}).EscapedPath()}, "region": map[string]int{"startLine": ev.Line}}}}})
		}
		return enc.Encode(map[string]any{"version": "2.1.0", "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]string{"name": "RepoSpect", "version": r.ToolVersion}}, "results": results, "invocations": []any{map[string]any{"executionSuccessful": r.Complete}}, "properties": map[string]any{"limitations": r.Limitations, "modules": r.Modules, "schema_version": r.SchemaVersion, "fingerprint_version": r.FingerprintVersion, "suppressions": r.Suppressions}}}})
	case "sbom":
		// Inventory identities are separate from resolved dependency relationships.
		// Do not infer a resolved version or graph edge from a manifest declaration.
		type entry struct {
			ref       string
			component f.Component
		}
		entries := []entry{}
		seen := map[string]bool{}
		for i, c := range r.Components {
			ref := componentRefs[i]
			if seen[ref] {
				continue
			}
			seen[ref] = true
			entries = append(entries, entry{ref, c})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].ref < entries[j].ref })
		components := []any{}
		for _, item := range entries {
			c := item.component
			components = append(components, map[string]any{
				"type": "library", "bom-ref": item.ref, "name": c.Name,
				"properties": []any{
					map[string]string{"name": "repospect:ecosystem", "value": c.Ecosystem},
					map[string]string{"name": "repospect:version-expression", "value": c.Version},
					map[string]string{"name": "repospect:resolution", "value": "not-established"},
				},
			})
		}
		modules, err := json.Marshal(r.Modules)
		if err != nil {
			return err
		}
		limits, err := json.Marshal(r.Limitations)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]any{
			"$schema":   "http://cyclonedx.org/schema/bom-1.5.schema.json",
			"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components,
			"metadata": map[string]any{
				"tools": []any{map[string]string{"vendor": "RepoSpect", "name": "repospect", "version": r.ToolVersion}},
				"properties": []any{
					map[string]string{"name": "repospect:coverage", "value": "npm manifests and lockfiles v2/v3, pinned Python requirements and Go require declarations; installed versions and dependency relationships are not established"},
					map[string]string{"name": "repospect:complete", "value": fmt.Sprint(r.Complete)},
					map[string]string{"name": "repospect:modules", "value": string(modules)},
					map[string]string{"name": "repospect:limitations", "value": string(limits)},
					map[string]string{"name": "repospect:schema-version", "value": r.SchemaVersion},
				},
			},
		})
	case "mermaid", "dot":
		ids := map[string]string{}
		for i, n := range r.Graph.Nodes {
			ids[n.ID] = fmt.Sprintf("n%d", i)
		}
		if format == "dot" {
			fmt.Fprintln(w, "digraph repospect {")
			for _, n := range r.Graph.Nodes {
				fmt.Fprintf(w, "  %s [label=%q];\n", ids[n.ID], n.Label)
			}
			for _, e := range r.Graph.Edges {
				fmt.Fprintf(w, "  %s -> %s [label=%q];\n", ids[e.From], ids[e.To], e.Kind+" ("+e.Relationship+")")
			}
			_, err := fmt.Fprintln(w, "}")
			return err
		}
		fmt.Fprintln(w, "flowchart TD")
		for _, n := range r.Graph.Nodes {
			label := strings.NewReplacer("&", "&amp;", "\"", "&quot;", "<", "&lt;", ">", "&gt;").Replace(n.Label)
			fmt.Fprintf(w, "  %s[\"%s\"]\n", ids[n.ID], label)
		}
		for _, e := range r.Graph.Edges {
			fmt.Fprintf(w, "  %s -->|%s, %s| %s\n", ids[e.From], e.Kind, e.Relationship, ids[e.To])
		}
		return nil
	case "text":
		fmt.Fprintf(w, "RepoSpect — Inspect before you execute.\n%d files, %d findings; risk priority %d/100 (not a probability)\n", r.Files, len(r.Findings), r.Risk)
		writeAutorun(w, r)
		ordered := append([]f.Finding(nil), r.Findings...)
		sort.SliceStable(ordered, func(i, j int) bool {
			a, b := ordered[i], ordered[j]
			if f.Rank(a.Severity) != f.Rank(b.Severity) {
				return f.Rank(a.Severity) > f.Rank(b.Severity)
			}
			if a.Evidence[0].File != b.Evidence[0].File {
				return a.Evidence[0].File < b.Evidence[0].File
			}
			return a.Evidence[0].Line < b.Evidence[0].Line
		})
		for _, v := range ordered {
			ev := v.Evidence[0]
			fmt.Fprintf(w, "\n[%s] %s %s\n  %s:%d — %s\n  Remediation: %s\n", v.Severity, v.ID, v.RuleID, scanner.Safe(ev.File), ev.Line, v.Description, v.Remediation)
		}
		if len(r.Graph.Edges) > 0 {
			labels := map[string]string{}
			for _, n := range r.Graph.Nodes {
				labels[n.ID] = n.Label
			}
			fmt.Fprintln(w, "\nStatic relationships:")
			for _, e := range r.Graph.Edges {
				if e.Kind != "contains" {
					fmt.Fprintf(w, "  %s -> %s [%s, %s; %s:%d]\n", labels[e.From], labels[e.To], e.Kind, e.Relationship, scanner.Safe(e.Evidence.File), e.Evidence.Line)
				}
			}
		}
		fmt.Fprintln(w, "\nModule coverage:")
		for _, module := range r.Modules {
			fmt.Fprintf(w, "  %s: %s (%d/%d inputs; %d issues)\n", scanner.Safe(module.Module), module.Status, module.Analyzed, module.Inputs, module.IssueCount)
			for _, issue := range module.Issues {
				fmt.Fprintf(w, "    %s: %s %s\n", issue.Code, scanner.Safe(issue.File), scanner.Safe(issue.Description))
			}
		}
		fmt.Fprintln(w, "\nCoverage limits:")
		for _, s := range r.Limitations {
			fmt.Fprintln(w, " -", s)
		}
		_, err := fmt.Fprintf(w, "Coverage complete within supported analysis: %t\n", r.Complete)
		return err
	default:
		return fmt.Errorf("unsupported format %q", f.RedactText(format))
	}
}
