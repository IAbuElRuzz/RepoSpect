package jsanalysis

import (
	"strings"
	"testing"
	"time"
)

func TestNormalizePreservesOffsets(t *testing.T) {
	for _, src := range []string{
		"import a from 'x'\nfoo()", "export default function () {}\nfoo()", "export const a = 1",
		"#!/usr/bin/env node\nimport * as é from \"y\" with {type:'json'}\n", "export {a as b} from './q';import('z')",
	} {
		out, _ := normalize(src)
		if len(out) != len(src) || strings.Count(out, "\n") != strings.Count(src, "\n") {
			t.Errorf("offsets changed: %q -> %q", src, out)
		}
	}
}

func TestNormalizeLeavesTextAlone(t *testing.T) {
	for _, src := range []string{
		"x = \"import a from 'x'\"", "// import a from 'x'\n", "`${a}\nimport b from 'c'`", "x = /import a from 'x'/", "o.import ; o.export",
	} {
		if out, info := normalize(src); out != src || len(info.imports) != 0 {
			t.Errorf("text rewritten: %q -> %q", src, out)
		}
	}
}

// Hostile input must finish quickly: work is bounded, not just eventually finite.
func TestAnalyzeHostileInputIsBounded(t *testing.T) {
	const n = 1 << 20
	repeat := func(s string) string { return strings.Repeat(s, n/len(s)) }
	doubling := "const a0='aaaaaaaa';"
	for _, c := range []string{"b", "c", "d", "e", "g", "h", "i", "j", "k", "l", "m"} {
		doubling += "const " + c + "0=a0+a0;const a0=" + c + "0;"
	}
	for name, src := range map[string]string{
		"parens": repeat("("), "unary": repeat("!") + "1", "arrows": repeat("a=>") + "1", "calls": "a" + repeat("()"),
		"members": "a" + repeat(".b()"), "sum": "x='a'" + repeat("+'a'"), "assign": repeat("a=") + "1", "templates": repeat("`${"),
		"nested calls": strings.Repeat("f(", 4000) + strings.Repeat(")", 4000), "functions": repeat("function a(){a()}"),
		"requires": repeat("require('./a');"), "constants": "const z='" + strings.Repeat("a", 4000) + "';" + repeat("exec(z+z);"),
		"arrays": "x(" + repeat("[],") + "1)", "blocks": repeat("{") + repeat("}"), "exports": repeat("export "), "imports": repeat("import {a "),
		"regex": repeat("/["), "comment": repeat("/*"), "doubling": doubling,
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			_, _ = Analyze("a.js", src)
			if d := time.Since(start); d > 20*time.Second {
				t.Fatalf("took %s", d)
			} else if d > time.Second {
				t.Logf("slow: %s", d)
			}
		})
	}
}

func FuzzAnalyze(f *testing.F) {
	for _, s := range []string{
		"import a, {b as c} from './x'; export default a", "const {exec}=require('child_process'); exec(`a${b}`)",
		"export * as n from 'y'; await import('z')", "class A { static { require('./q') } #x=1 }", "`${`${/[/]/}`}`", "for (const [a=eval(b)] of c) with(d){}",
		"module.exports = exports = {a, b(){}, ['c']: d}", "(function(cp){cp.exec('x')}).call(this)", "#!\nexport", "\"\\", "`\\",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		if out, _ := normalize(src); len(out) != len(src) {
			t.Fatal("offsets changed")
		}
		start := time.Now()
		result, err := Analyze("d/a.js", src)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("%d bytes took %s", len(src), d)
		}
		if err != nil {
			if err.Error() == "JavaScript parser failure" {
				t.Fatal("parser or analyzer panicked")
			}
			return
		}
		for _, e := range result.Events {
			p := e.Position
			if e.Unit < 0 || e.Unit >= len(result.Units) || e.Target >= len(result.Units) || p.Line < 1 || p.Column < 1 || p.EndLine < p.Line || p.EndLine == p.Line && p.EndColumn < p.Column {
				t.Fatalf("invalid event %+v", e)
			}
		}
	})
}
