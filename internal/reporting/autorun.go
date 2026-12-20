package reporting

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/IAbuElRuzz/RepoSpect/internal/scanner"
	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
)

// maxSummaryTargets bounds the per-trigger file list in text output.
const maxSummaryTargets = 8

type autorunEntry struct {
	at      f.Evidence
	label   string
	targets []string
	inline  []f.Finding
	unknown bool
}

// writeAutorun prints what runs automatically, and what each trigger reaches,
// ahead of individual findings. It reads only the report graph.
func writeAutorun(w io.Writer, r f.Report) {
	nodes := map[string]f.Node{}
	for _, n := range r.Graph.Nodes {
		nodes[n.ID] = n
	}
	out := map[string][]f.Edge{}
	defined := map[string]f.Evidence{}
	for _, e := range r.Graph.Edges {
		if e.Kind == "contains" {
			continue
		}
		out[e.From] = append(out[e.From], e)
		if e.Kind == "defines" {
			defined[e.To] = e.Evidence
		}
	}
	byFile := map[string][]f.Finding{}
	for _, v := range r.Findings {
		byFile[v.Evidence[0].File] = append(byFile[v.Evidence[0].File], v)
	}
	entries := []autorunEntry{}
	for _, n := range r.Graph.Nodes {
		if n.Kind != "trigger" && n.Kind != "entrypoint" {
			continue
		}
		e := autorunEntry{label: n.Label, at: defined[n.ID]}
		if n.Kind == "entrypoint" && len(out[n.ID]) > 0 {
			e.at = out[n.ID][0].Evidence
		}
		lines := map[int]bool{}
		seen := map[string]bool{n.ID: true}
		queue := []string{n.ID}
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			for _, edge := range out[id] {
				if edge.Evidence.File == e.at.File {
					lines[edge.Evidence.Line] = true
				}
				if seen[edge.To] {
					continue
				}
				seen[edge.To] = true
				switch nodes[edge.To].Kind {
				case "file":
					if edge.Relationship != "unknown" {
						e.targets = append(e.targets, nodes[edge.To].Label)
					}
				case "unresolved":
					e.unknown = true
				}
				queue = append(queue, edge.To)
			}
		}
		// Findings on the trigger's own command lines (for example a piped
		// download written directly in the task) belong to this trigger.
		for _, v := range byFile[e.at.File] {
			if lines[v.Evidence[0].Line] && !strings.HasPrefix(v.RuleID, "RS11") && v.RuleID != "RS100" && v.RuleID != "RS200" {
				e.inline = append(e.inline, v)
			}
		}
		sort.Strings(e.targets)
		entries = append(entries, e)
	}
	defer func() {
		if len(r.SurfacesUnsupported) == 0 {
			return
		}
		fmt.Fprintln(w, "\nNot analyzed (unsupported auto-run files):")
		for _, u := range r.SurfacesUnsupported {
			fmt.Fprintf(w, "  %s  %s\n", scanner.Safe(u.File), scanner.Safe(u.Surface))
		}
	}()
	if len(entries) == 0 {
		fmt.Fprintf(w, "\nRuns automatically: nothing found in supported surfaces (%s)\n", strings.Join(scanner.SupportedSurfaces, ", "))
		return
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].at.File != entries[j].at.File {
			return entries[i].at.File < entries[j].at.File
		}
		return entries[i].at.Line < entries[j].at.Line
	})
	plural := "s"
	if len(entries) == 1 {
		plural = ""
	}
	fmt.Fprintf(w, "\nRuns automatically (%d trigger%s; when the tool and its trust settings allow):\n", len(entries), plural)
	for _, e := range entries {
		fmt.Fprintf(w, "  %s:%d  %s\n", scanner.Safe(e.at.File), e.at.Line, scanner.Safe(e.label))
		if len(e.inline) > 0 {
			fmt.Fprintf(w, "    in the command itself: %s\n", summarize(e.inline))
		}
		for i, t := range e.targets {
			if i == maxSummaryTargets {
				fmt.Fprintf(w, "    -> … %d more files\n", len(e.targets)-i)
				break
			}
			line := "    -> " + scanner.Safe(t)
			if found := byFile[t]; len(found) > 0 {
				line += " (" + summarize(found) + ")"
			}
			fmt.Fprintln(w, line)
		}
		if e.unknown {
			fmt.Fprintln(w, "    -> target not resolved statically")
		}
	}
}

// summarize renders "N finding(s): SEV RULE, ..." with distinct pairs, most
// severe first.
func summarize(found []f.Finding) string {
	pairs := []string{}
	seen := map[string]bool{}
	sorted := append([]f.Finding(nil), found...)
	sort.SliceStable(sorted, func(i, j int) bool { return f.Rank(sorted[i].Severity) > f.Rank(sorted[j].Severity) })
	for _, v := range sorted {
		p := v.Severity + " " + v.RuleID
		if !seen[p] {
			seen[p] = true
			pairs = append(pairs, p)
		}
	}
	if len(pairs) > 4 {
		pairs = append(pairs[:4], "…")
	}
	noun := "findings"
	if len(found) == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s: %s", len(found), noun, strings.Join(pairs, ", "))
}
