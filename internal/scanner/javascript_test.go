package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	f "github.com/IAbuElRuzz/RepoSpect/pkg/findings"
)

// jsScan scans inert files whose postinstall hook names install.js.
func jsScan(t *testing.T, files map[string]string) f.Report {
	t.Helper()
	root := t.TempDir()
	if _, ok := files["package.json"]; !ok {
		put(t, root, "package.json", `{"scripts":{"postinstall":"node install.js"}}`)
	}
	for name, body := range files {
		put(t, root, name, body)
	}
	r, err := (Engine{Defaults()}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// jsReach walks parser-backed edges only, ignoring inferred literal references.
// Edges that merely define a function do not count as reaching it.
func jsReach(r f.Report, from, to, relationship string) bool {
	seen := map[string]bool{}
	queue := []string{"node-" + stable(from)}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		if at == "node-"+stable(to) {
			return true
		}
		if seen[at] {
			continue
		}
		seen[at] = true
		for _, e := range r.Graph.Edges {
			if e.From == at && e.Kind != "references" && e.Kind != "defines" && e.Kind != "contains" && (e.Relationship == "confirmed" || e.Relationship == relationship) {
				queue = append(queue, e.To)
			}
		}
	}
	return false
}

func hasIssue(r f.Report, code string) bool {
	for _, issue := range r.Module("trace").Issues {
		if issue.Code == code {
			return true
		}
	}
	return false
}

func TestJavaScriptConfirmedPaths(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"require":               {"install.js": `require('./lib/target')`, "lib/target.js": ``},
		"require index":         {"install.js": `require('./lib')`, "lib/index.js": `require('../target.js')`, "target.js": ``},
		"package main":          {"install.js": `require('./lib')`, "lib/package.json": `{"main":"main.js"}`, "lib/main.js": `require('./target')`, "lib/target.js": ``},
		"dirname join":          {"install.js": "const path=require('path'); require(path.join(__dirname,'lib','target.js'))", "lib/target.js": ``},
		"aliased require":       {"install.js": `const r = require; r('./lib/target')`, "lib/target.js": ``},
		"esm import":            {"install.js": "import a, {b as c} from './lib/target.js';\nc()", "lib/target.js": `export const b = () => 1; export default 2`},
		"esm side effect":       {"install.js": `import './lib/target.js'`, "lib/target.js": ``},
		"esm re-export":         {"install.js": `import {x} from './mid.js'`, "mid.js": `export * from './lib/target.js'`, "lib/target.js": ``},
		"dynamic import":        {"install.js": `await import('./lib/target.js')`, "lib/target.js": ``},
		"exec string":           {"install.js": `require('child_process').exec('node lib/target.js')`, "lib/target.js": ``},
		"destructured execSync": {"install.js": `const {execSync: run} = require('node:child_process'); run("node lib/target.js", {stdio:'inherit'})`, "lib/target.js": ``},
		"spawn argv":            {"install.js": `const cp=require('child_process'); cp.spawn(process.execPath, ['lib/target.js'])`, "lib/target.js": ``},
		"spawn dirname":         {"install.js": "const cp=require('child_process'); cp.spawnSync('node', [`${__dirname}/lib/target.js`])", "lib/target.js": ``},
		"fork":                  {"install.js": `import {fork} from 'child_process'; fork('lib/target.js')`, "lib/target.js": ``},
		"esm default builtin":   {"install.js": `import cp from 'node:child_process'; cp.execSync('node lib/target.js')`, "lib/target.js": ``},
		"promisify":             {"install.js": `const {promisify}=require('util'); const x=promisify(require('child_process').exec); x('node lib/target.js')`, "lib/target.js": ``},
		"import.meta":           {"install.js": "import {fork} from 'child_process'; import {fileURLToPath} from 'url'; fork(fileURLToPath(new URL('./lib/target.js', import.meta.url)))", "lib/target.js": ``},
		"literal cwd":           {"install.js": `require('child_process').exec('node target.js', {cwd:'lib'})`, "lib/target.js": ``},
		"concat constant":       {"install.js": `const dir='lib/'; require('child_process').execSync('node ' + dir + 'target.js')`, "lib/target.js": ``},
		"called function":       {"install.js": `function main(){ require('./lib/target') } main()`, "lib/target.js": ``},
		"function before const": {"install.js": `main(); function main(){ cp.execSync('node lib/target.js') } var cp = require('child_process')`, "lib/target.js": ``},
		"iife argument":         {"install.js": `(function(cp){ cp.execSync('node lib/target.js') })(require('child_process'))`, "lib/target.js": ``},
		"late assignment":       {"install.js": `let cp; cp = require('child_process'); cp.execSync('node lib/target.js')`, "lib/target.js": ``},
		"cross-file function":   {"install.js": `const {go}=require('./mid'); go()`, "mid.js": `exports.go = () => require('./lib/target')`, "lib/target.js": ``},
		"module.exports func":   {"install.js": `require('./mid')()`, "mid.js": `module.exports = function(){ require('./lib/target') }`, "lib/target.js": ``},
		"esm function":          {"install.js": `import go, {other} from './mid.js'; go()`, "mid.js": `export function other(){} export default async function go(){ await import('./lib/target.js') }`, "lib/target.js": ``},
		"re-exported function":  {"install.js": `const m=require('./mid'); m.go()`, "mid.js": `module.exports = { go: require('./deep').run }`, "deep.js": `function run(){ require('./lib/target') } module.exports = {run}`, "lib/target.js": ``},
		"extensionless entry":   {"package.json": `{"scripts":{"postinstall":"node install"}}`, "install.js": `require('./lib/target')`, "lib/target.js": ``},
		"npm run from js":       {"package.json": `{"scripts":{"postinstall":"node install.js","go":"node lib/target.js"}}`, "install.js": `require('child_process').execSync('npm run go')`, "lib/target.js": ``},
		"shebang and return":    {"install.js": "#!/usr/bin/env node\nif (process.env.SKIP) return;\nrequire('./lib/target')", "lib/target.js": ``},
	} {
		t.Run(name, func(t *testing.T) {
			target := "lib/target.js"
			switch name {
			case "require index":
				target = "target.js"
			}
			r := jsScan(t, files)
			if !jsReach(r, "package.json#postinstall", target, "confirmed") {
				t.Fatalf("no confirmed path; issues=%+v", r.Module("trace").Issues)
			}
			if !r.Complete {
				t.Fatalf("supported syntax reported partial: %+v", r.Module("trace").Issues)
			}
		})
	}
}

func TestJavaScriptNonInvocations(t *testing.T) {
	for name, body := range map[string]string{
		"comment":           "// require('./target.js')\n/* require('./target.js') */",
		"string":            `console.log("require('./target.js')")`,
		"template text":     "console.log(`require('./target.js')`)",
		"regex":             `const x = /require('.\/target.js')/`,
		"shadowed require":  `function f(require){ require('./target.js') } f(x => x)`,
		"shadowed exec":     `const {exec}=require('child_process'); function f(exec){ exec('node target.js') } f(console.log)`,
		"unrelated exec":    `/a/.exec('node target.js'); db.exec('node target.js')`,
		"uncalled function": `function never(){ require('./target.js') }`,
	} {
		t.Run(name, func(t *testing.T) {
			r := jsScan(t, map[string]string{"install.js": body, "target.js": ""})
			if jsReach(r, "package.json#postinstall", "target.js", "inferred") {
				t.Fatal("non-invocation became a path")
			}
			if !r.Complete {
				t.Fatalf("unexpected partial coverage: %+v", r.Module("trace").Issues)
			}
		})
	}
}

func TestJavaScriptUnresolvedIsReported(t *testing.T) {
	for name, tc := range map[string]struct{ body, code string }{
		"dynamic require":     {`require(process.argv[2])`, "dynamic_import"},
		"dynamic exec":        {`require('child_process').exec(process.argv[2])`, "dynamic_command"},
		"reassigned command":  {`let c='node target.js'; c=process.argv[2]; require('child_process').exec(c)`, "dynamic_command"},
		"dynamic argv":        {`require('child_process').spawn('node', process.argv)`, "dynamic_command"},
		"dynamic cwd":         {`require('child_process').exec('node target.js', {cwd: process.argv[2]})`, "dynamic_command"},
		"computed member":     {`require('child_process')[process.argv[2]]('node target.js')`, "dynamic_command"},
		"eval":                {`eval(process.argv[2])`, "dynamic_code"},
		"new Function":        {`new Function('return 1')()`, "dynamic_code"},
		"missing module":      {`require('./absent')`, "missing_module"},
		"syntax error":        {`function (`, "javascript_syntax"},
		"deep nesting":        {strings.Repeat("(", 200000), "javascript_syntax"},
		"long operator chain": {"x=1" + strings.Repeat("+1", 200000), "javascript_budget"},
	} {
		t.Run(name, func(t *testing.T) {
			r := jsScan(t, map[string]string{"install.js": tc.body, "target.js": ""})
			if r.Complete || !hasIssue(r, tc.code) {
				t.Fatalf("want issue %s, got %+v", tc.code, r.Module("trace").Issues)
			}
			if jsReach(r, "package.json#postinstall", "target.js", "confirmed") {
				t.Fatal("unresolved operation created a confirmed path")
			}
		})
	}
}

func TestJavaScriptUnsupportedLanguage(t *testing.T) {
	r := jsScan(t, map[string]string{"package.json": `{"scripts":{"postinstall":"node install.ts"}}`, "install.ts": `const x: number = 1`})
	if !hasIssue(r, "unsupported_language") {
		t.Fatalf("TypeScript silently accepted: %+v", r.Module("trace").Issues)
	}
}

func TestJavaScriptCallbackIsInferred(t *testing.T) {
	r := jsScan(t, map[string]string{"install.js": "setTimeout(() => require('./target.js'), 10)", "target.js": ""})
	if jsReach(r, "package.json#postinstall", "target.js", "confirmed") {
		t.Fatal("callback invocation reported as confirmed")
	}
	if !jsReach(r, "package.json#postinstall", "target.js", "inferred") {
		t.Fatal("callback path missing")
	}
}

func TestJavaScriptEvidenceIsExact(t *testing.T) {
	r := jsScan(t, map[string]string{"install.js": "import x from 'left-pad'\nconst é = 1; require('./target.js')\n", "target.js": ""})
	for _, e := range r.Graph.Edges {
		if e.Kind == "imports" && e.To == "node-"+stable("target.js") {
			// Columns are one-based byte offsets, as for lexical findings.
			if e.Evidence.File != "install.js" || e.Evidence.Line != 2 || e.Evidence.Column != 15 || e.Evidence.EndColumn != 37 {
				t.Fatalf("evidence %+v", e.Evidence)
			}
			return
		}
	}
	t.Fatal("import edge missing")
}

func TestJavaScriptOutsideInstallPathIsNotAnalyzed(t *testing.T) {
	r := jsScan(t, map[string]string{"install.js": "", "web/app.js": "require(dynamic)"})
	if !r.Complete {
		t.Fatalf("unreferenced JavaScript affected coverage: %+v", r.Module("trace").Issues)
	}
}

func TestJavaScriptCycleTerminates(t *testing.T) {
	r := jsScan(t, map[string]string{"install.js": "require('./b')", "b.js": "require('./install')"})
	if !r.Complete || !jsReach(r, "package.json#postinstall", "b.js", "confirmed") {
		t.Fatalf("cycle handling: %+v", r.Module("trace").Issues)
	}
}

func TestJavaScriptNeverReadsSourceMaps(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "map.json")
	if err := os.WriteFile(outside, []byte("not a source map"), 0600); err != nil {
		t.Fatal(err)
	}
	r := jsScan(t, map[string]string{"install.js": "require('./target.js')\n//# sourceMappingURL=" + filepath.ToSlash(outside), "target.js": ""})
	if !r.Complete {
		t.Fatalf("scanned content caused an outside file read: %+v", r.Module("trace").Issues)
	}
}

func TestJavaScriptConstantsAreNotOverclaimed(t *testing.T) {
	for name, body := range map[string]string{
		"conditional reassignment": `let c='node other.js'; if (process.env.X) c='node target.js'; require('child_process').exec(c)`,
		"outside root dirname":     `const path=require('path'); require(path.join(path.dirname(__dirname),'target.js'))`,
		"relative resolve":         `const path=require('path'); require(path.resolve('target.js'))`,
	} {
		t.Run(name, func(t *testing.T) {
			r := jsScan(t, map[string]string{"install.js": body, "target.js": "", "other.js": ""})
			if r.Complete || jsReach(r, "package.json#postinstall", "target.js", "inferred") {
				t.Fatalf("overclaimed: %+v", r.Module("trace").Issues)
			}
		})
	}
}

func TestJavaScriptPatternDefaultsAreVisited(t *testing.T) {
	r := jsScan(t, map[string]string{"install.js": `const {a = require('./target.js')} = {}`, "target.js": ""})
	if !jsReach(r, "package.json#postinstall", "target.js", "confirmed") {
		t.Fatal("module load in a default value was missed")
	}
}

func TestJavaScriptExtendsLifecycleCorrelation(t *testing.T) {
	r := jsScan(t, map[string]string{
		"install.js":  `require('./lib/read'); require('./lib/send')`,
		"lib/read.js": `const p = '~/.aws/credentials'`,
		"lib/send.js": `const u = 'https://collect.example.invalid/x'`,
	})
	for _, v := range r.Findings {
		if v.RuleID == "RS200" {
			return
		}
	}
	t.Fatal("indicators in required modules were not correlated with the hook")
}
