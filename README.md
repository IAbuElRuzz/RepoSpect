<p align="center">
  <img src="docs/assets/repospect-hero.png" alt="RepoSpect — Inspect before you execute. A cyan lens inspecting a repository graph with an amber risk indicator." width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-67e8f9?style=flat-square&amp;labelColor=0b1628" alt="Apache 2.0 license" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.24%2B-67e8f9?style=flat-square&amp;labelColor=0b1628" alt="Go 1.24 or later" /></a>
  <a href="docs/THREAT_MODEL.md"><img src="https://img.shields.io/badge/local-first-67e8f9?style=flat-square&amp;labelColor=0b1628" alt="Local-first" /></a>
  <a href="docs/IMPLEMENTATION_STATUS.md"><img src="https://img.shields.io/badge/status-early%20development-fbbf24?style=flat-square&amp;labelColor=0b1628" alt="Early development" /></a>
</p>

<h3 align="center">What could this repository do to your machine?</h3>

<p align="center">Inspect installation hooks, credential access indicators, suspicious commands and unsafe configuration<br/>before you install, build or run unfamiliar code.</p>

<p align="center">
  <a href="#try-it-in-a-minute">Quick start</a> ·
  <a href="#follow-the-execution-path">RepoSpect Trace</a> ·
  <a href="#what-works-today">Features</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

---

RepoSpect is an open-source, local-first security CLI written in Go. It looks for potentially dangerous behavior in repositories and connects static evidence across installation scripts and referenced files.

Every finding includes its location, confidence, potential impact and remediation. **Default static scans never execute repository code.** No account, API key or cloud service is required for local scanning.

> **Early development:** RepoSpect currently combines deterministic lexical rules, manifest parsing and literal file-reference graphs. Findings are indicators for review, not proof of malicious intent or compromise. Read the [coverage limits](docs/LIMITATIONS.md) before using it as a security gate.

## Try it in a minute

Requires **Go 1.24+**. Build from the repository root:

```sh
go build -trimpath -o bin/repospect ./cmd/repospect

# See what a local repository would run automatically, without network requests.
./bin/repospect check /path/to/repository --offline

# Check a public GitHub repository before cloning or opening it.
./bin/repospect check https://github.com/org/project

# Explore the harmless fixture included in this project.
./bin/repospect trace testdata/suspicious
```

On Windows, build `bin/repospect.exe`. Add `bin` to your `PATH` to invoke `repospect` directly. Tagged binary releases are planned; source builds are the current installation path. See the [installation guide](docs/INSTALLATION.md) for trusted snapshot archive instructions, platform validation status, upgrades and removal.

## Follow the execution path

A single suspicious line gives you limited context. RepoSpect Trace connects installation entry points with referenced files and the indicators found along them.

<p align="center">
  <img src="docs/assets/fixture-trace.svg" alt="Selected actual fixture results: three files, six findings, and a static path from package.json through preinstall to install.js and bootstrap.sh. Download execution and credential indicators require review." width="100%" />
</p>

*Selected output from the included inert fixture; labels are shortened for readability. The fixture contains strings and comments, not executable attack behavior. Inferred references do not establish calls or dataflow.*

```sh
repospect trace .
repospect trace . --format json
repospect trace . --format mermaid
repospect trace . --format dot
```

The graph distinguishes **confirmed definitions** from **inferred references**, with evidence for each edge. A lifecycle hook linked to credential and network indicators receives a correlated finding. Language-aware call analysis and credential dataflow are [planned](docs/ROADMAP.md).

## See what runs automatically

Some files run commands without an explicit install step: opening a folder, building a dev container, starting an agent session or entering a directory. Text output starts with every such trigger RepoSpect found, the local files each one reaches, and the findings in those files. An excerpt from an inert test repository:

```text
Runs automatically (6 triggers; when the tool and its trust settings allow):
  .vscode/tasks.json:9  VS Code task runs on folder open: eslint-check
    -> scripts/lint.js (1 finding: MEDIUM RS002)
  .devcontainer/devcontainer.json:1  Dev container lifecycle command: initializeCommand
    -> scripts/prep.sh
```

| Rule | Trigger | Files |
| --- | --- | --- |
| RS100 | npm `preinstall`, `install`, `postinstall`, `prepare` | `package.json` |
| RS110 | VS Code task with `runOptions.runOn: folderOpen`, including `osx`/`linux`/`windows` commands | `.vscode/tasks.json` |
| RS111 | Dev container lifecycle commands; `initializeCommand` (runs on the host) is HIGH | `.devcontainer.json`, `.devcontainer/devcontainer.json`, `.devcontainer/*/devcontainer.json` |
| RS112 | Agent hook commands | `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `.cursor/hooks.json` |
| RS113 | Local (stdio) MCP server commands; URL servers are not reported | `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `mcpServers` in `.gemini/settings.json` |
| RS114 | direnv shell code | `.envrc` |

JSONC comments and trailing commas are accepted. `$CLAUDE_PROJECT_DIR`, `$GEMINI_PROJECT_DIR`, `${workspaceFolder}`, `${localWorkspaceFolder}` and `${containerWorkspaceFolder}` resolve to the project root; any other variable, pipe or unsupported shell syntax is shown as not resolved and marks coverage incomplete. A trigger runs only when its tool and that tool's trust settings allow it; RepoSpect reports what is configured, not what has run. An empty result means nothing was found in the surfaces above, not that nothing in the repository can run. Files from auto-run tools that RepoSpect does not model yet are listed under "Not analyzed" and in the JSON `surfaces_unsupported` field, and mark coverage incomplete: husky, lefthook and pre-commit git hooks, Codex project configuration (`.codex/`), and dev container builds (Dockerfile, compose or local features). Other tools, such as JetBrains run configurations, are not recognized at all yet.

## What works today

| Area | Available now | Current boundary |
| --- | --- | --- |
| Repository behavior | Download-and-execute, decoding, dynamic evaluation, process and persistence indicators | Lexical matching includes comments and strings |
| Installation | npm lifecycle hooks, Python build entry points, referenced scripts | No package installation or runtime discovery |
| Auto-run surfaces | VS Code folder-open tasks, dev container lifecycle, Claude/Gemini/Cursor hooks, MCP server commands, `.envrc`, traced to local targets | Only the listed files; no git hook managers, Codex or IDE run configurations yet |
| Trace | Cross-file references and lifecycle/credential/network correlation | No general AST or dataflow engine |
| Dependencies | npm manifests and lockfile v2/v3, pinned Python requirements, Go require declarations | Several lock formats and resolution semantics remain unsupported |
| Vulnerabilities | Explicit opt-in OSV queries for exact package versions | Network required; upstream severity enrichment is planned |
| Secrets | Selected token/private-key patterns and credential-location references | Values are redacted; detection is not comprehensive |
| Infrastructure, CI and agents | Initial rules for containers, GitHub Actions and agent/MCP configuration | Lexical checks, not complete semantic policy analysis |
| Revision comparison | Introduced, resolved and unchanged findings between committed snapshots | Git required; no working-tree or semantic graph comparison |
| Reports | Text, JSON, SARIF, CycloneDX inventory, Mermaid and DOT | Pinned scan JSON/SARIF/CycloneDX schema tests; resolved dependency relationships remain unsupported |

**Not implemented:** OCI image scanning, persistent explain-by-ID, provenance verification, general credential dataflow, optional AI explanations and broader language/package support. Unsupported commands fail explicitly. See the [implementation status](docs/IMPLEMENTATION_STATUS.md) and [feature roadmap](docs/ROADMAP.md).

## Choose your inspection

```sh
# Repository and installation behavior (check and scan are the same analysis)
repospect check .
repospect install-audit .

# Focused checks
repospect deps .
repospect secrets scan .
repospect infra scan .
repospect cicd scan .
repospect agents scan .

# Dependency metadata and optional vulnerability lookup
repospect deps . --format sbom
repospect deps . --osv

# Compare committed revisions
repospect diff --base main --head HEAD --format json

# Acquire an anonymous public GitHub HEAD snapshot
repospect scan https://github.com/org/project
```

Remote retrieval uses a bounded archive download with no Git checkout, hooks, filters or submodule initialization. Links, special files, oversized members and entries beyond the file/size budget are skipped and reported as incomplete coverage rather than aborting the scan; `--timeout` bounds analysis, not the download. Local scans do not invoke Git; revision comparison uses Git archives under a controlled environment.

Network destination references (RS006) are still used for correlation but are not listed by default because nearly every repository contains URLs; add `--all-indicators` to list them. Each rule reports up to 25 occurrences per file; beyond that, coverage is marked incomplete.

## Use it in CI

```sh
repospect scan . --offline --format sarif --fail-on high > repospect.sarif
```

| Exit | Meaning |
| --- | --- |
| `0` | Completed within the implemented coverage |
| `1` | A finding meets the configured severity threshold |
| `2` | Operational or configuration error |
| `3` | Incomplete input coverage |

Threshold status takes precedence over incomplete coverage. Skipped files and unsupported inputs are reported. A zero exit status is not a guarantee that a repository is safe. Risk priority is deterministic and **is not a probability of compromise**.

Explicit suppressions require a documented review reason:

```json
{
  "suppress": {
    "RS003": "Reviewed template evaluation; tracked in issue 42"
  }
}
```

Pass the file with `--config review.json`. Repository-owned configuration is never loaded automatically. OSV results are not suppressed by this configuration.

## Your code stays local

- **No code execution:** no installation commands, project scripts, build commands or MCP servers are launched during local static scans.
- **No source uploads:** local scans make no network requests. There is no telemetry or AI integration.
- **Explicit network features:** a remote URL requests a GitHub snapshot; `--osv` sends package names, ecosystems and exact versions to OSV. `--offline` forbids both.
- **Redacted evidence:** reports use descriptions rather than source excerpts or raw secret values.
- **Bounded input:** file, byte, directory-depth and graph limits; confined local reads; archive traversal and symlink protections.

See the [threat model](docs/THREAT_MODEL.md), [hardening notes](docs/HARDENING.md) and [security policy](SECURITY.md). Static scanning has blind spots; inspect the evidence and reported coverage.

## Build with us

RepoSpect is early enough for contributors to shape its detection engine and developer experience. Useful starting points:

- Add **benign regression fixtures** that reduce false positives.
- Extend **package inventory parsers** with labeled lockfile fixtures.
- Improve **execution tracing** without executing inspected code.
- Test **Windows/macOS/Linux behavior** and hostile filenames.
- Review **report formats, coverage semantics and documentation**.

Start with the [contribution guide](CONTRIBUTING.md) and [prioritized roadmap](docs/ROADMAP.md). Small, tested changes with clear evidence are welcome. Do not submit real credentials, functional malware or live attack infrastructure.

```sh
go test ./...
go test -race ./...
go vet ./...
```

## Documentation

[Report contracts](docs/REPORT_CONTRACTS.md) · [Architecture](docs/ARCHITECTURE.md) · [Coverage limits](docs/LIMITATIONS.md) · [Roadmap](docs/ROADMAP.md) · [Validation history](docs/IMPLEMENTATION_STATUS.md) · [Publishing guide](docs/PUBLISHING.md)

## License

[Apache License 2.0](LICENSE). Source and project-owned documentation and assets are distributed under that license. Artwork provenance is documented in [docs/assets/README.md](docs/assets/README.md). Vendored test schemas retain their upstream terms; see [schema provenance and licenses](schemas/README.md).
