package scanner

import (
	"context"
	"testing"
)

func TestShellUnresolvedCoverage(t *testing.T) {
	for _, body := range []string{
		`sh -c "echo harmless"`, `sh -ec 'echo harmless'`, `node --eval="1"`,
		`node --require preload.js target.js`, `python -m example`, `python -W ignore target.js`,
		`cd absent || node target.js`, `echo ok | node target.js`, `node target.js &`,
		`cd sub; node target.js`, `if true; then node target.js; fi`,
		`node "$TARGET"`, `node *.js`, `npm target`,
	} {
		t.Run(body, func(t *testing.T) {
			root := t.TempDir()
			put(t, root, "entry.sh", body)
			put(t, root, "target.js", "// inert")
			r, err := (Engine{Defaults()}).Scan(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			m := r.Module("trace")
			if r.Complete || m.Status != "partial" || m.IssueCount == 0 || m.Inputs == 0 {
				t.Fatalf("unresolved syntax reported complete: %+v", m)
			}
			for _, e := range r.Graph.Edges {
				if e.Kind == "executes" && e.Relationship == "confirmed" {
					t.Fatalf("unsupported syntax created confirmed target: %+v", e)
				}
			}
		})
	}
}

func TestShellSupportedTargets(t *testing.T) {
	for _, command := range []string{`node target.js`, `node -- 'target.js'`, `node "target.js"`, "# node fake.js\nnode target.js", `env MODE=test node target.js`} {
		t.Run(command, func(t *testing.T) {
			root := t.TempDir()
			put(t, root, "entry.sh", command)
			put(t, root, "target.js", "// inert")
			r, err := (Engine{Defaults()}).Scan(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if !r.Complete {
				t.Fatalf("simple syntax unexpectedly partial: %+v", r.Modules)
			}
			count := 0
			for _, e := range r.Graph.Edges {
				if e.Kind == "executes" && e.Relationship == "confirmed" {
					count++
					if e.To != "node-"+stable("target.js") {
						t.Fatal("wrong target")
					}
				}
			}
			if count != 1 {
				t.Fatalf("got %d confirmed script targets", count)
			}
			// The shell file and the JavaScript file it starts are separate inputs.
			if r.Module("trace").Inputs != 2 || r.Module("trace").Analyzed != 2 {
				t.Fatal("shell input not counted")
			}
		})
	}
}

func TestShellNpmChain(t *testing.T) {
	root := t.TempDir()
	put(t, root, "package.json", `{"scripts":{"preinstall":"npm run build","build":"node target.js"}}`)
	put(t, root, "target.js", "// inert")
	r, err := (Engine{Defaults()}).Scan(context.Background(), root)
	if err != nil || !r.Complete {
		t.Fatalf("%v %+v", err, r.Modules)
	}
	found := false
	for _, e := range r.Graph.Edges {
		if e.Kind == "invokes" && e.Relationship == "confirmed" && e.To == "node-"+stable("package.json#build") {
			found = true
		}
	}
	if !found {
		t.Fatal("missing supported npm run edge")
	}
}

func FuzzParseShell(f *testing.F) {
	for _, s := range []string{"node target.js", "sh -c 'echo inert'", "cd missing || node x.js", "'unterminated", "# comment\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 65536 {
			t.Skip()
		}
		commands, _ := parseShell(s)
		for _, c := range commands {
			if c.Line < 1 || len(c.Words) == 0 {
				t.Fatal("invalid parsed command")
			}
		}
	})
}
