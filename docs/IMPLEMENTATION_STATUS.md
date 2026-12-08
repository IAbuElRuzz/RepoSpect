# Implementation status

## First implementation batch — local validation

The user authorized continuation after roadmap review. This batch addresses RS-P01–P03 without changing the branch or publishing anything.

- **Metadata privacy:** `pkg/findings/redaction.go` creates independent output copies with supported credential-pattern redaction across report fields. All six report formats and text/JSON revision output use it. CLI errors are redacted; OSV identifiers are opaque hashes, and dependency metadata matching supported credential patterns is withheld from OSV with partial coverage. Analysis inputs and existing semantic fingerprints remain unchanged by output rendering.
- **Coverage consistency:** invalid npm manifests now affect both dependency and trace modules. Go replacement/parser failures and script/reference-edge budgets have module-specific reasons. OSV counts unique inventories before filtering so unresolved versions remain visible. Shell inputs are counted explicitly.
- **Shell uncertainty:** interpreter options (including inline code/module forms), pipelines/conditionals/background syntax, compound keywords, unsupported double-quoted escapes and dynamic/glob targets reduce coverage. Directory changes stop subsequent target resolution instead of assuming a successful cwd change. Simple literal script targets and explicit npm run chains remain supported.

Validation: full `go test -race ./...` and `go vet ./...`; native build; direct original-gap smoke checks; all six output formats and native diff text/JSON canary checks. The demo remains exit 0, 3 files, 7 findings and 13 edges. A 3-second parser fuzz run completed 88,740 executions without failure; this brief run is not proof of parser safety. OSV tests use injected transport, never live credential or vulnerability requests.

Compatibility: some previously completed shell scans now return partial coverage (exit 3 unless a severity threshold takes precedence). OSV finding IDs changed to opaque hashes; semantic fingerprints remain separate. Trace counts include manifest and shell-command-body inputs, not only files. No schema fields were removed.

Remaining limits: redaction is pattern-based and does not detect arbitrary or encoded secrets; raw in-process scanner models retain input metadata and callers must use the redacted output boundary. General shell/language semantics, global graph resource budgets, standard-report schema conformance, packaged installation, signing and independent accuracy validation remain outstanding. These fixes are locally validated, not a released or production-ready milestone.


## Verified assessment — 2026-12-08

Baseline b592501 includes structured module coverage, semantic fingerprints/evidence ranges, strict bounded configuration, a trusted-tool runner and a simple-shell/npm parser. These are partial foundations, not completed M1/M2 milestones. Metadata redaction, module consistency, unsupported inline-shell coverage and schema validation remain gaps. See the [assessment](REPOSITORY_ASSESSMENT.md) and [capability matrix](CAPABILITY_MATRIX.md).

Project tests with race/coverage and vet passed across eight packages on Go 1.27.4 darwin/amd64. [Hosted CI](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/42380709383) also passed three OS jobs. No public release, GoReleaser snapshot, full native distribution matrix or independent accuracy benchmark was validated. These facts supersede the historical notes below where they differ. No feature implementation was performed in this assessment.

## Historical implementation notes

## Local scan and trace milestone

Changed: cmd/repospect, pkg/findings, internal/scanner, internal/reporting, rules, testdata/suspicious.

Implemented bounded discovery, 13 lexical rules, npm/Python install entry point detection, deterministic findings, reasoned suppression, severity policy, redaction, static execution-reference graphs and lifecycle/credential/network correlation. Exports: text, JSON, SARIF, CycloneDX inventory, Mermaid and DOT.

Validated with scanner regression tests, CLI policy/error tests and report serialization tests. The harmless 3-file fixture produces 7 findings and a manifest → lifecycle script → JavaScript file → shell file reference chain. All inferred edges are labeled; strings and comments are deliberately analyzed and can produce indicators.

Limitations: no general AST, dataflow or binary analysis. Read docs/LIMITATIONS.md. Security: no project execution or source transmission; confinement and resource limits are enforced.

## Acquisition, dependencies and revisions milestone

Changed: internal/acquisition, internal/dependencies, internal/revision, internal/scanner/inventory.go, CLI flags and commands.

Implemented bounded anonymous GitHub HEAD archive acquisition, dependency inventory for npm declarations/lockfile v2-v3, pinned Python requirements and Go require declarations, explicit OSV package/version lookup, and committed-revision comparison using Git archives.

Validated with hostile ZIP path/link tests, URL validation, injected HTTP transport tests for OSV success/malformed/pagination responses, and a temporary Git repository integration test for introduced findings. Live GitHub/OSV requests are unverified in this environment: shell DNS resolution is unavailable. Unsupported lockfiles and snapshot links fail or reduce coverage explicitly.

## Release foundation milestone

Changed: README.md, LICENSE, SECURITY.md, CONTRIBUTING.md, Makefile, docs, .github/workflows and .goreleaser.yaml.

Added cross-platform CI configuration, pinned action references, draft release automation, checksums, threat model, hardening guidance, scoring methodology and roadmap. Signing is not configured. Hosted workflows and GoReleaser configuration have not been executed here.

Local validation: go test ./... and go test -race ./... passed across all six tested packages; go vet ./... passed. Native macOS build and Linux/Windows amd64 cross-builds passed. Cross-builds do not establish runtime compatibility. A 3-second command-reference fuzz run passed with 72,541 executions. A 3-second archive-extraction fuzz run passed with 5,653 executions; neither brief fuzz run establishes parser safety. No precision/recall or production performance claims are made.

## Next milestone

Add established OCI and specialized scanner integrations with explicit failure/coverage semantics; validate output schemas; replace lexical references with language-aware call/dataflow analysis; expand package ecosystems and labeled false-positive regressions; validate release workflows and add signing/provenance. image scan and persistent explain remain explicit unsupported commands, not implemented modules.
