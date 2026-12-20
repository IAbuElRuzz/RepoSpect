package scanner

import (
	"reflect"
	"testing"
)

func TestSurfacesConsideredListed(t *testing.T) {
	r := scanFiles(t, Defaults(), map[string]string{"main.go": "package main\n"})
	if !reflect.DeepEqual(r.SurfacesConsidered, SupportedSurfaces) {
		t.Fatalf("surfaces_considered = %v", r.SurfacesConsidered)
	}
	if r.SurfacesUnsupported == nil || len(r.SurfacesUnsupported) != 0 || !r.Complete {
		t.Fatalf("plain repository: unsupported=%v complete=%t", r.SurfacesUnsupported, r.Complete)
	}
}

// B4: present but unmodeled auto-run files must not yield complete coverage.
func TestUnsupportedSurfacesMakeCoveragePartial(t *testing.T) {
	r := scanFiles(t, Defaults(), map[string]string{
		".husky/pre-commit":               "npx lint-staged\n",
		".husky/_/husky.sh":               "# generated helper\n",
		"lefthook.yml":                    "pre-commit:\n  commands: {}\n",
		".pre-commit-config.yaml":         "repos: []\n",
		".codex/config.toml":              "[mcp_servers.x]\ncommand = \"node\"\n",
		".devcontainer/devcontainer.json": `{"build":{"dockerfile":"Dockerfile"},"features":{"./local":{},"ghcr.io/devcontainers/features/node:1":{}}}`,
	})
	got := map[string]string{}
	for _, u := range r.SurfacesUnsupported {
		got[u.File] = u.Surface
	}
	want := map[string]string{
		".husky/pre-commit":               "git hooks (husky)",
		"lefthook.yml":                    "git hooks (lefthook)",
		".pre-commit-config.yaml":         "git hooks (pre-commit)",
		".codex/config.toml":              "Codex configuration",
		".devcontainer/devcontainer.json": "dev container build",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("surfaces_unsupported = %v\nwant %v", got, want)
	}
	if r.Complete {
		t.Fatal("unmodeled auto-run files must make coverage partial")
	}
	issues := 0
	for _, i := range r.Module("surfaces").Issues {
		if i.Code == "unsupported_surface" {
			issues++
		}
	}
	if issues != len(want) {
		t.Fatalf("unsupported_surface issues = %d, want %d", issues, len(want))
	}
}

func TestImageOnlyDevcontainerIsFullySupported(t *testing.T) {
	r := scanFiles(t, Defaults(), map[string]string{".devcontainer.json": `{"image":"x","features":{"ghcr.io/devcontainers/features/node:1":{}}}`})
	if len(r.SurfacesUnsupported) != 0 || !r.Complete {
		t.Fatalf("image-only dev container: %v complete=%t", r.SurfacesUnsupported, r.Complete)
	}
}
