package scanner

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
)

// Auto-run surfaces are configuration files that cause a tool to run a
// command because a repository was opened, a container was built, an agent
// session started, or a directory was entered. Each detected command becomes
// a trigger node that feeds the same bounded shell trace as npm scripts.

type trigger struct {
	rule, severity, label, impact, remediation string
	line                                       int
	command                                    string
	// variants replace command on one platform (VS Code osx/linux/windows).
	variants []variant
}

type variant struct {
	platform, command string
	line              int
}

// SupportedSurfaces names every auto-run surface the scanner analyzes, in
// user-facing words. Absence of triggers is only meaningful within this list.
var SupportedSurfaces = []string{"npm lifecycle scripts", "VS Code folder-open tasks", "dev container lifecycle commands", "Claude/Gemini/Cursor hooks", "MCP server commands", "direnv .envrc"}

const (
	surfaceVSCodeTasks  = "VS Code tasks"
	surfaceDevcontainer = "devcontainer"
	surfaceAgent        = "agent settings"
	surfaceMCP          = "MCP configuration"
	surfaceEnvrc        = "direnv"
)

func hasPathSuffix(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "/"+suffix)
}

// surfaceOf returns the surface kind of a scanned file, or "".
func surfaceOf(name string) string {
	base := path.Base(name)
	switch {
	case hasPathSuffix(name, ".vscode/tasks.json"):
		return surfaceVSCodeTasks
	case base == ".devcontainer.json", hasPathSuffix(name, ".devcontainer/devcontainer.json"),
		base == "devcontainer.json" && path.Base(path.Dir(path.Dir(name))) == ".devcontainer":
		return surfaceDevcontainer
	case hasPathSuffix(name, ".claude/settings.json"), hasPathSuffix(name, ".claude/settings.local.json"),
		hasPathSuffix(name, ".gemini/settings.json"), hasPathSuffix(name, ".cursor/hooks.json"):
		return surfaceAgent
	case base == ".mcp.json", hasPathSuffix(name, ".vscode/mcp.json"), hasPathSuffix(name, ".cursor/mcp.json"):
		return surfaceMCP
	case base == ".envrc":
		return surfaceEnvrc
	}
	return ""
}

// workspaceBase is the directory a surface's commands run from: the folder
// that contains the tool directory (.vscode, .devcontainer, ...).
func workspaceBase(name string) string {
	dir := path.Dir(name)
	if path.Base(path.Dir(dir)) == ".devcontainer" {
		return path.Dir(path.Dir(dir))
	}
	switch path.Base(dir) {
	case ".vscode", ".claude", ".gemini", ".cursor", ".devcontainer":
		return path.Dir(dir)
	}
	return dir
}

// shellJoin renders an exec-form argument list for the simple-shell tracer.
func shellJoin(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\n'\"\\$`;&|<>(){}*?[]#~") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

// group collects leaves sharing the first n path elements, in document order.
func group(leaves []jsonLeaf, n int, keep func(jsonLeaf) bool) ([]string, map[string][]jsonLeaf) {
	order := []string{}
	groups := map[string][]jsonLeaf{}
	for _, l := range leaves {
		if len(l.Path) < n || !keep(l) {
			continue
		}
		k := strings.Join(l.Path[:n], "\x00")
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], l)
	}
	return order, groups
}

func lastKey(l jsonLeaf) string { return l.Path[len(l.Path)-1] }

func vscodeTriggers(leaves []jsonLeaf) []trigger {
	out := []trigger{}
	order, tasks := group(leaves, 2, func(l jsonLeaf) bool { return l.Path[0] == "tasks" })
	for _, k := range order {
		task := tasks[k]
		line, label, command, script, taskType := 0, "", "", "", ""
		args := []string{}
		platform := map[string]*struct {
			command string
			args    []string
			line    int
		}{}
		for _, l := range task {
			rest := l.Path[2:]
			if len(rest) >= 2 && (rest[0] == "osx" || rest[0] == "linux" || rest[0] == "windows") && (rest[1] == "command" || rest[1] == "args") {
				p := platform[rest[0]]
				if p == nil {
					p = &struct {
						command string
						args    []string
						line    int
					}{}
					platform[rest[0]] = p
				}
				if rest[1] == "command" && len(rest) == 2 {
					p.command, p.line = l.Value, l.Line
				} else if rest[1] == "args" && len(rest) == 3 {
					p.args = append(p.args, l.Value)
					if p.line == 0 {
						p.line = l.Line
					}
				}
				continue
			}
			switch {
			case len(rest) == 2 && rest[0] == "runOptions" && rest[1] == "runOn" && l.Value == "folderOpen":
				line = l.Line
			case len(rest) == 1 && rest[0] == "label":
				label = l.Value
			case len(rest) == 1 && rest[0] == "command":
				command = l.Value
			case len(rest) == 1 && rest[0] == "script":
				script = l.Value
			case len(rest) == 1 && rest[0] == "type":
				taskType = l.Value
			case len(rest) == 2 && rest[0] == "args":
				args = append(args, l.Value)
			}
		}
		if line == 0 {
			continue
		}
		if command == "" && taskType == "npm" && script != "" {
			command = "npm run " + shellJoin([]string{script})
		} else if len(args) > 0 {
			command = command + " " + shellJoin(args)
		}
		if label == "" {
			label = "task " + k[len("tasks\x00"):]
		}
		t := trigger{rule: "RS110", severity: "HIGH", label: "VS Code task runs on folder open: " + displayName(label),
			impact:      "Opening the folder in a trusted VS Code workspace can run this task without a further command",
			remediation: "Review the task before trusting the workspace; set task.allowAutomaticTasks to off", line: line, command: command}
		for _, name := range []string{"osx", "linux", "windows"} {
			p := platform[name]
			if p == nil {
				continue
			}
			c, a := p.command, p.args
			if c == "" {
				c = strings.SplitN(command, " ", 2)[0]
			}
			if len(a) == 0 && p.command == "" {
				continue
			}
			if len(a) > 0 {
				c += " " + shellJoin(a)
			}
			t.variants = append(t.variants, variant{name, c, p.line})
		}
		out = append(out, t)
	}
	return out
}

var devcontainerHooks = []string{"initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"}

func devcontainerTriggers(leaves []jsonLeaf) []trigger {
	out := []trigger{}
	for _, hook := range devcontainerHooks {
		// String or array form has path [hook] or [hook, i]; object form has
		// [hook, name] or [hook, name, i]. Each object entry runs separately.
		order, cmds := group(leaves, 1, func(l jsonLeaf) bool { return l.Path[0] == hook })
		for _, k := range order {
			parts := cmds[k]
			byName := map[string][]jsonLeaf{}
			names := []string{}
			for _, l := range parts {
				name := ""
				if len(l.Path) >= 2 && !isIndex(l.Path[1]) {
					name = l.Path[1]
				}
				if _, ok := byName[name]; !ok {
					names = append(names, name)
				}
				byName[name] = append(byName[name], l)
			}
			for _, name := range names {
				p := byName[name]
				command := p[0].Value
				if len(p) > 1 || isIndex(lastKey(p[0])) {
					values := []string{}
					for _, l := range p {
						values = append(values, l.Value)
					}
					command = shellJoin(values)
				}
				label := hook
				if name != "" {
					label += " (" + displayName(name) + ")"
				}
				t := trigger{"RS111", "MEDIUM", "Dev container lifecycle command: " + label,
					"Building or starting the dev container runs this command inside the container",
					"Review lifecycle commands before building the container", p[0].Line, command, nil}
				if hook == "initializeCommand" {
					t.severity = "HIGH"
					t.impact = "initializeCommand runs on the host machine, outside the container, before it is built"
					t.remediation = "Review the command before opening the folder in a dev container"
				}
				out = append(out, t)
			}
		}
	}
	return out
}

func isIndex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// agentHookTriggers covers Claude Code, Gemini CLI and Cursor hook files: any
// command string under the top-level hooks object, keyed by event name.
func agentHookTriggers(leaves []jsonLeaf) []trigger {
	out := []trigger{}
	for _, l := range leaves {
		if len(l.Path) < 3 || l.Path[0] != "hooks" || lastKey(l) != "command" {
			continue
		}
		out = append(out, trigger{"RS112", "HIGH", "Agent hook command on " + displayName(l.Path[1]),
			"An AI coding agent runs this command automatically on the named event once the project is trusted",
			"Review hooks before trusting the project in the agent", l.Line, l.Value, nil})
	}
	return out
}

// mcpTriggers covers local (stdio) MCP servers; URL servers launch nothing.
func mcpTriggers(leaves []jsonLeaf) []trigger {
	out := []trigger{}
	order, servers := group(leaves, 2, func(l jsonLeaf) bool { return l.Path[0] == "mcpServers" || l.Path[0] == "servers" })
	for _, k := range order {
		command, line := "", 0
		args := []string{}
		for _, l := range servers[k] {
			rest := l.Path[2:]
			switch {
			case len(rest) == 1 && rest[0] == "command":
				command, line = l.Value, l.Line
			case len(rest) == 2 && rest[0] == "args":
				args = append(args, l.Value)
			}
		}
		if line == 0 {
			continue
		}
		if len(args) > 0 {
			command += " " + shellJoin(args)
		}
		out = append(out, trigger{"RS113", "MEDIUM", "Project MCP server launches a local command: " + displayName(servers[k][0].Path[1]),
			"An agent client that enables this project server starts the command with the user's privileges",
			"Review the server command before approving project MCP servers", line, command, nil})
	}
	return out
}

// surfaceTriggers parses one surface file; an error means it was not analyzed.
func surfaceTriggers(kind, body string) ([]trigger, error) {
	if kind == surfaceEnvrc {
		return []trigger{{"RS114", "MEDIUM", "direnv .envrc runs shell code on directory entry",
			"After `direnv allow`, entering the directory runs this file in the user's shell",
			"Review .envrc before running direnv allow", 1, body, nil}}, nil
	}
	if strings.TrimSpace(body) == "" {
		return nil, nil
	}
	leaves, err := jsonLeaves(stripJSONC(body))
	if err != nil {
		return nil, err
	}
	switch kind {
	case surfaceVSCodeTasks:
		return vscodeTriggers(leaves), nil
	case surfaceDevcontainer:
		return devcontainerTriggers(leaves), nil
	case surfaceAgent:
		return append(agentHookTriggers(leaves), mcpTriggers(leaves)...), nil
	case surfaceMCP:
		return mcpTriggers(leaves), nil
	}
	return nil, nil
}

// surfaceGraph reports auto-run triggers and connects them to the shell trace.
func surfaceGraph(r *f.Report, o Options, files map[string]string, scripts map[string]map[string]string) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		kind := surfaceOf(name)
		if kind == "" {
			if surface, desc := unsupportedSurface(name); surface != "" {
				recordUnsupported(r, name, surface, desc)
			}
			continue
		}
		if kind == surfaceDevcontainer && devcontainerBuild(files[name]) {
			recordUnsupported(r, name, "dev container build", "Dockerfile, compose or local feature steps run while the container is built; they are not traced")
		}
		r.Module("surfaces").Inputs++
		triggers, err := surfaceTriggers(kind, files[name])
		if err != nil {
			r.Issue("surfaces", "partial", "invalid_surface", Safe(name), "Auto-run configuration could not be parsed ("+kind+"); its commands were not analyzed")
			continue
		}
		r.Module("surfaces").Analyzed++
		for i, t := range triggers {
			addFinding(r, o, t.rule, t.severity, "autorun", name, t.line, t.label, t.impact, t.remediation)
			id := fmt.Sprintf("%s#trigger:%d", name, i)
			ev := f.Evidence{File: name, Line: t.line, Kind: "configuration", Description: "Auto-run trigger (" + kind + "); runs only when the tool and its trust settings allow it"}
			r.Graph.Nodes = append(r.Graph.Nodes, f.Node{ID: id, Kind: "trigger", Label: Safe(t.label)})
			r.Graph.Edges = append(r.Graph.Edges, f.Edge{From: name, To: id, Kind: "defines", Relationship: "confirmed", Evidence: ev})
			if strings.TrimSpace(t.command) != "" {
				addShellCommands(r, files, scripts, id, name, workspaceBase(name), expandRootVariables(kind, t.command), t.line)
			}
			for _, v := range t.variants {
				vid := id + "#" + v.platform
				vev := f.Evidence{File: name, Line: v.line, Kind: "configuration", Description: "Platform-specific command; used only on " + v.platform}
				r.Graph.Nodes = append(r.Graph.Nodes, f.Node{ID: vid, Kind: "platform", Label: Safe(t.label + " (" + v.platform + ")")})
				r.Graph.Edges = append(r.Graph.Edges, f.Edge{From: id, To: vid, Kind: "selects", Relationship: "inferred", Evidence: vev})
				addShellCommands(r, files, scripts, vid, name, workspaceBase(name), expandRootVariables(kind, v.command), v.line)
			}
		}
	}
}

// rootVariables name only the workspace root, so they resolve to "." relative
// to workspaceBase. Any other variable stays dynamic and unresolved.
var rootVariables = map[string]*regexp.Regexp{
	surfaceAgent:        regexp.MustCompile(`\$\{(?:CLAUDE|GEMINI)_PROJECT_DIR\}|\$(?:CLAUDE|GEMINI)_PROJECT_DIR\b`),
	surfaceVSCodeTasks:  regexp.MustCompile(`\$\{workspaceFolder\}`),
	surfaceDevcontainer: regexp.MustCompile(`\$\{(?:localWorkspaceFolder|containerWorkspaceFolder)\}`),
}

func expandRootVariables(kind, command string) string {
	if re := rootVariables[kind]; re != nil {
		return re.ReplaceAllLiteralString(command, ".")
	}
	return command
}

// withoutSurfaceCommand returns the first RS011 match on a surface line that is
// not a "command" key; surface detectors report those commands precisely.
func withoutSurfaceCommand(rule Rule, line string) []int {
	for _, m := range rule.Pattern.FindAllStringIndex(line, -1) {
		if !strings.HasPrefix(strings.ToLower(line[m[0]:m[1]]), `"command"`) {
			return m
		}
	}
	return nil
}

// displayName makes a repository-controlled name safe for descriptions:
// control and format characters become '?', and length is bounded.
func displayName(s string) string {
	s = Safe(s)
	if r := []rune(s); len(r) > 64 {
		s = string(r[:63]) + "…"
	}
	return s
}

// unsupportedSurface recognizes auto-run-capable files whose commands are not
// analyzed yet. Their presence makes coverage partial instead of complete.
func unsupportedSurface(name string) (surface, description string) {
	base, dir := path.Base(name), path.Base(path.Dir(name))
	switch {
	case dir == ".husky" && !strings.HasPrefix(base, "_") && !strings.HasPrefix(base, "."):
		return "git hooks (husky)", "Husky git hook runs on git operations once installation sets core.hooksPath"
	case base == "lefthook.yml" || base == ".lefthook.yml" || base == "lefthook.yaml" || base == ".lefthook.yaml" || base == "lefthook-local.yml":
		return "git hooks (lefthook)", "Lefthook commands run on git operations once hooks are installed"
	case base == ".pre-commit-config.yaml":
		return "git hooks (pre-commit)", "pre-commit hooks run on git operations after pre-commit install"
	case dir == ".codex":
		return "Codex configuration", "Codex project configuration can start commands such as MCP servers"
	}
	return "", ""
}

// devcontainerBuild reports build steps that run repository content while the
// container is built: a Dockerfile, compose services, or local features.
func devcontainerBuild(body string) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(stripJSONC(body)), &top) != nil {
		return false
	}
	for _, key := range []string{"build", "dockerFile", "dockerfile", "dockerComposeFile"} {
		if _, ok := top[key]; ok {
			return true
		}
	}
	var features map[string]json.RawMessage
	if json.Unmarshal(top["features"], &features) == nil {
		for id := range features {
			if strings.HasPrefix(id, "./") || strings.HasPrefix(id, "../") {
				return true
			}
		}
	}
	return false
}

func recordUnsupported(r *f.Report, name, surface, description string) {
	r.SurfacesUnsupported = append(r.SurfacesUnsupported, f.UnsupportedSurface{File: Safe(name), Surface: surface, Description: description})
	r.Issue("surfaces", "partial", "unsupported_surface", Safe(name), "Auto-run file not analyzed ("+surface+"): "+description)
}
