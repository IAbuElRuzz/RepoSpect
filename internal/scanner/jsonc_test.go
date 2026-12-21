package scanner

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestStripJSONC(t *testing.T) {
	in := "{\n  // line comment\n  \"url\": \"https://x.invalid//a\", /* block\n comment */\n  \"q\": \"a\\\"//b\",\n  \"list\": [1, 2,],\n}\n"
	out := stripJSONC(in)
	if len(out) != len(in) || strings.Count(out, "\n") != strings.Count(in, "\n") {
		t.Fatalf("stripping must preserve offsets and lines:\n%q\n%q", in, out)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stripped JSONC is not JSON: %v\n%s", err, out)
	}
	want := map[string]any{"url": "https://x.invalid//a", "q": `a"//b`, "list": []any{1.0, 2.0}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v", got)
	}
}

func TestJSONLeavesPathsAndLines(t *testing.T) {
	in := "{\n \"tasks\": [\n  {\"label\": \"a\"},\n  {\"runOptions\": {\"runOn\": \"folderOpen\"},\n   \"args\": [\"x\", 2]}\n ]\n}"
	leaves, err := jsonLeaves(in)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, l := range leaves {
		got = append(got, strings.Join(l.Path, ".")+"="+l.Value+"@"+string(rune('0'+l.Line)))
	}
	want := []string{"tasks.0.label=a@3", "tasks.1.runOptions.runOn=folderOpen@4", "tasks.1.args.0=x@5", "tasks.1.args.1=2@5"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func FuzzStripJSONC(f *testing.F) {
	for _, seed := range []string{`{"a":1}`, "{// c\n\"a\":[1,],}", `{"a":"/*x*/"}`, "/* unterminated", `"\`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := stripJSONC(in)
		if len(out) != len(in) || strings.Count(out, "\n") != strings.Count(in, "\n") {
			t.Fatalf("offsets changed for %q", in)
		}
		if json.Valid([]byte(in)) && out != in {
			t.Fatalf("valid JSON changed: %q -> %q", in, out)
		}
		_, _ = jsonLeaves(out)
	})
}
