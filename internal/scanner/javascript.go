package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/IAbuElRuzz/RepoSpect/internal/jsanalysis"
	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
)

const (
	maxJSFiles = 500
	maxJSBytes = 1 << 20 // per file, bounding parser memory
	maxJSTotal = 16 << 20
	maxJSEdges = 20000
)

// jsEntry is a JavaScript file started with a known working directory.
type jsEntry struct{ file, base string }

func nodeShebang(body string) bool {
	line, _, _ := strings.Cut(body, "\n")
	return strings.HasPrefix(line, "#!") && strings.Contains(line, "node")
}

// resolveModule applies Node's file, extension and directory lookup to a
// cleaned scan-root path. It considers only files collected by this scan.
func resolveModule(target string, files map[string]string) (string, bool) {
	candidates := func(base string) (string, bool) {
		for _, suffix := range []string{"", ".js", ".json", ".node"} {
			if _, ok := files[base+suffix]; ok {
				return base + suffix, true
			}
		}
		return "", false
	}
	if found, ok := candidates(target); ok {
		return found, true
	}
	var manifest struct {
		Main string `json:"main"`
	}
	if body, ok := files[path.Join(target, "package.json")]; ok && json.Unmarshal([]byte(body), &manifest) == nil && manifest.Main != "" {
		main := path.Join(target, manifest.Main)
		if found, ok := candidates(main); ok {
			return found, true
		}
		if found, ok := candidates(path.Join(main, "index")); ok {
			return found, true
		}
	}
	return candidates(path.Join(target, "index"))
}

// localModule resolves a relative or scan-root specifier from a file.
func localModule(from, spec string, files map[string]string) (string, bool) {
	target := ""
	switch {
	case strings.HasPrefix(spec, jsanalysis.RootMark):
		target = path.Clean(strings.TrimPrefix(spec, jsanalysis.RootMark))
	case strings.HasPrefix(spec, "/"):
		return "", false
	default:
		target = path.Join(path.Dir(from), spec)
	}
	if target == ".." || strings.HasPrefix(target, "../") {
		return "", false
	}
	return resolveModule(target, files)
}

type jsFile struct {
	result jsanalysis.Result
	base   string
}

func jsUnit(file string, u jsanalysis.Unit, index int) string {
	if index == 0 {
		return file
	}
	return fmt.Sprintf("%s#function:%s@%d", file, u.Name, u.Offset)
}

// jsGraph follows JavaScript reachable from traced commands: module loads,
// resolvable function calls and child_process launches. Edges describe syntax;
// none proves that a branch executed.
func jsGraph(ctx context.Context, r *f.Report, files map[string]string, scripts map[string]map[string]string, queue []jsEntry) {
	analyzed := map[string]*jsFile{}
	order := []string{}
	external := map[string]bool{}
	total, edges := 0, 0
	issue := func(code, file, description string) { r.Issue("trace", "partial", code, file, description) }
	link := func(from, to, kind string, certain bool, file string, p jsanalysis.Position, description string) {
		if edges++; edges > maxJSEdges {
			if edges == maxJSEdges+1 {
				issue("javascript_budget", file, "JavaScript graph edge limit reached")
			}
			return
		}
		relationship := "confirmed"
		if !certain {
			relationship = "inferred"
		}
		if kind == "unresolved" {
			kind, relationship = "calls", "unknown"
		}
		r.Graph.Edges = append(r.Graph.Edges, f.Edge{From: from, To: to, Kind: kind, Relationship: relationship, Evidence: f.Evidence{File: file, Line: p.Line, Column: p.Column, EndLine: p.EndLine, EndColumn: p.EndColumn, Kind: "javascript-syntax", Provenance: "repospect/goja-parser", Description: description}})
	}
	node := func(id, kind, label string) {
		if edges <= maxJSEdges {
			r.Graph.Nodes = append(r.Graph.Nodes, f.Node{ID: id, Kind: kind, Label: Safe(label)})
		}
	}
	unresolved := func(from, id, file string, e jsanalysis.Event, code, description string) {
		node(id, "unresolved", description)
		link(from, id, "unresolved", e.Certain, file, e.Position, description)
		issue(code, file, description)
	}

	for len(queue) > 0 && ctx.Err() == nil {
		entry := queue[0]
		queue = queue[1:]
		name := entry.file
		if done, ok := analyzed[name]; ok {
			if done.base != entry.base {
				issue("ambiguous_directory", name, "JavaScript file starts from several working directories; only the first was resolved")
			}
			continue
		}
		state := &jsFile{base: entry.base}
		analyzed[name] = state
		switch ext := path.Ext(name); ext {
		case ".js", ".cjs", ".mjs", "":
		case ".json":
			continue
		case ".node":
			issue("native_module", name, "Native module was not analyzed")
			continue
		default:
			issue("unsupported_language", name, "Only JavaScript syntax is analyzed; other languages and extensions are not")
			continue
		}
		r.Module("trace").Inputs++
		body := files[name]
		if len(body) > maxJSBytes || total+len(body) > maxJSTotal || len(order) >= maxJSFiles {
			issue("javascript_budget", name, "JavaScript analysis size or file limit reached")
			continue
		}
		total += len(body)
		result, err := jsanalysis.Analyze(name, body)
		if err != nil {
			issue("javascript_syntax", name, "JavaScript syntax is outside the supported grammar")
			continue
		}
		r.Module("trace").Analyzed++
		state.result = result
		order = append(order, name)
		if result.Truncated {
			issue("javascript_budget", name, "JavaScript nesting, size or unsupported construct limit reached")
		}
		active := map[int]bool{}
		for _, e := range result.Events {
			active[e.Unit] = true
			if e.Kind == jsanalysis.LocalCall {
				active[e.Target] = true
			}
		}
		for _, e := range result.Exports {
			if e.Module == "" {
				active[e.Unit] = true
			}
		}
		for i, u := range result.Units {
			if i > 0 && active[i] {
				node(jsUnit(name, u, i), "function", "Function "+u.Name)
				link(name, jsUnit(name, u, i), "defines", true, name, u.Position, "JavaScript function definition; not a call")
			}
		}
		for i, e := range result.Events {
			from := jsUnit(name, result.Units[e.Unit], e.Unit)
			id := fmt.Sprintf("%s#operation:%d", name, i)
			switch e.Kind {
			case jsanalysis.Import:
				if !jsanalysis.IsLocal(e.Module) {
					module := "module:" + strings.TrimPrefix(e.Module, "node:")
					if !external[module] {
						external[module] = true
						node(module, "module", "External or built-in module: "+strings.TrimPrefix(module, "module:"))
					}
					link(from, module, "imports", e.Certain, name, e.Position, "Module load; package contents were not analyzed")
					continue
				}
				target, ok := localModule(name, e.Module, files)
				if !ok {
					unresolved(from, id, name, e, "missing_module", "Local module is absent from the scanned files")
					continue
				}
				link(from, target, "imports", e.Certain, name, e.Position, "Statically resolved local module load")
				queue = append(queue, jsEntry{target, entry.base})
			case jsanalysis.LocalCall:
				link(from, jsUnit(name, result.Units[e.Target], e.Target), "calls", e.Certain, name, e.Position, "Statically resolved function reference")
			case jsanalysis.Unresolved:
				unresolved(from, id, name, e, e.Code, e.Detail)
			case jsanalysis.Command:
				node(id, "process", e.API+" call")
				link(from, id, "launches", e.Certain, name, e.Position, "Process launch with constant arguments; execution not established")
				if edges > maxJSEdges {
					continue
				}
				base, ok := jsDirectory(entry.base, e.Cwd)
				if !ok {
					issue("dynamic_command", name, "Command working directory is outside the scan root")
					continue
				}
				launch := func(target, base string) { queue = append(queue, jsEntry{target, base}) }
				if e.Argv == nil {
					addShellCommands(r, files, scripts, id, name, base, unroot(e.Shell, base), e.Position.Line, launch)
					continue
				}
				words := []shellWord{}
				for _, argument := range e.Argv {
					words = append(words, shellWord{Text: unroot(argument, base)})
				}
				r.Module("trace").Inputs++
				r.Module("trace").Analyzed++
				addCommands(r, files, scripts, id, name, base, []shellCommand{{Words: words, Line: 1}}, e.Position.Line, launch)
			}
		}
	}

	// Calls across files need every module's exports, so they are linked last.
	var export func(file, member string, depth int) (string, bool)
	export = func(file, member string, depth int) (string, bool) {
		state := analyzed[file]
		if state == nil || state.result.Units == nil || depth > 16 {
			return "", false
		}
		found, ok := state.result.Exports[member]
		if !ok && member == "default" {
			found, ok = state.result.Exports[""]
		}
		if ok {
			if found.Module == "" {
				return jsUnit(file, state.result.Units[found.Unit], found.Unit), true
			}
			if target, local := localModule(file, found.Module, files); local && jsanalysis.IsLocal(found.Module) {
				return export(target, found.Member, depth+1)
			}
			return "", false
		}
		for i, star := range state.result.Stars {
			if i >= 16 {
				break
			}
			if target, local := localModule(file, star, files); local && jsanalysis.IsLocal(star) {
				if id, ok := export(target, member, depth+4); ok {
					return id, true
				}
			}
		}
		return "", false
	}
	for _, name := range order {
		if ctx.Err() != nil {
			return
		}
		state := analyzed[name]
		for i, e := range state.result.Events {
			if e.Kind != jsanalysis.ModuleCall {
				continue
			}
			target, ok := localModule(name, e.Module, files)
			if !ok {
				continue // the module load itself is already unresolved
			}
			from := jsUnit(name, state.result.Units[e.Unit], e.Unit)
			if id, ok := export(target, e.Member, 0); ok {
				link(from, id, "calls", e.Certain, name, e.Position, "Statically resolved call to an exported function")
			} else {
				unresolved(from, fmt.Sprintf("%s#operation:%d", name, i), name, e, "unresolved_export", "Called export was not resolved to a function")
			}
		}
	}
}

func jsDirectory(base, cwd string) (string, bool) {
	switch {
	case cwd == "":
		return base, true
	case strings.HasPrefix(cwd, jsanalysis.RootMark):
		base = path.Clean(strings.TrimPrefix(cwd, jsanalysis.RootMark))
	case strings.HasPrefix(cwd, "/"):
		return "", false
	default:
		base = path.Join(base, cwd)
	}
	return base, base != ".." && !strings.HasPrefix(base, "../")
}

// unroot rewrites scan-root paths relative to the command's working directory.
func unroot(s, base string) string {
	up := "./"
	if base != "." {
		up = strings.Repeat("../", strings.Count(base, "/")+1)
	}
	return strings.ReplaceAll(s, jsanalysis.RootMark, up)
}
