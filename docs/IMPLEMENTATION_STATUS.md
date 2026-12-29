# Implementation status

## 2026-12-29 — RS-P18 JavaScript slice

Added parser-backed JavaScript paths from traced entry points; grammar, budgets and gaps are in [LIMITATIONS.md](LIMITATIONS.md). goja was chosen after comparing candidates: go-fast exhausted the stack on deeply nested input, tdewolff/parse exposes no syntax positions, and esbuild links a full bundler. Static import/export is rewritten in place with offsets preserved because goja parses scripts only.

Tests cover confirmed paths, non-invocations, unresolved operations, exact ranges, hostile input and a fuzz target; `go vet` and `go test -race ./...` pass locally. Static scans of published esbuild, cypress, node-sass, puppeteer and ngrok packages completed without unsupported JavaScript syntax; esbuild's reported launch and unresolved commands were checked against its source. This is not an accuracy measurement. RS-P10 and the remainder of RS-P11 are still open, as are Python, TypeScript and secret flows (RS-P21).

## 2026-12-29 — RS-P07 argument and help correctness

Fixed the reproduced target-selection bug: paths after `--` are strictly positional. Help exits 0 on stdout without scanning. Regression tests cover delimiter, flag ordering, spaces/Unicode, missing values, unknown flags and help forms; `go vet` and `go test -race ./...` pass locally on macOS. Hosted validation is pending. P07 remains partial: text confidence/impact/review guidance and shell completions are not implemented.

## 2026-12-09 — Hosted packaging and RS-P06 release-trust foundation

Hosted validation at 39ce9ce: [all six test/package jobs passed](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48270032950). The package jobs exercised pinned Syft installation, six-target archives/SBOMs, native CLI smoke, offline SBOM schema checks and two cold-cache native binary builds on Linux amd64, macOS arm64 and Windows amd64. This is separate from the still-unexecuted tag-only signing workflow.

Pushed c8511bb (scan contracts/packaging). The three hosted package jobs passed on Linux amd64, macOS arm64 and Windows amd64 in [run 48156031027](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48156031027). The Windows Go job exposed CRLF conversion of a pinned vendor license; 342592d preserves upstream schema/license bytes with Git attributes. No schema digests were weakened or normalized during validation.

RS-P06 now has pinned Syft archive inventories, a strict GitHub attestation verifier, tag-only signing configuration and reproducibility checks. Six local CycloneDX 1.5 SBOMs validate against the vendored schema and exactly match bundled file names/SHA-256 digests, including upstream license material. The binary cataloger identifies runtime Go components without misclassifying the test-only validator as linked code. Syft is release-only and uses explicit configuration with enrichment/update/license-network lookups disabled.

All six packaged binaries matched two committed-source builds in separate source directories with initially empty caches on the same macOS amd64 host, using Go 1.27.4. This measures same-builder binary repeatability, not independent builders or archive reproducibility. The signed release is configured to include this evidence plus final archives, SBOMs and checksums, and to reject tampered bytes/wrong issuer/workflow/commit before creating a draft. Ten Python regression tests pass for wrapper failure/identity policy, tool digest rejection, inventory integrity and build mismatch handling; these are not cryptographic proof.

P06 remains partial: no real signing/tagged pipeline, offline signed-bundle verification, independently operated build comparison or production-readiness claim. No tag or release was created. See [verification contract](RELEASE_VERIFICATION.md), [platform evidence](INSTALLATION.md) and [release gates](RELEASE_STRATEGY.md).

Hosted follow-up: all six test/package jobs passed after the byte-preservation fix at 342592d ([run 48252688812](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48252688812)). This validates P04/P05 on that commit; P06 adds new steps and needs separate CI evidence.

## 2026-12-08 — RS-P05 local packaging validation

Preserved the existing GoReleaser v2.8.2 configuration and exercised it before extending the archive file list. The original archive included nested documentation assets but omitted the demo and several linked/supporting files. All six updated archives now contain the demo, docs/assets, schemas/licenses, legacy fixture, changelog, contribution guide and validation helper. Pinned configuration validation and snapshot cross-builds passed; all archive checksums, required contents and relative Markdown/HTML links passed.

Native macOS amd64 packaged smoke passed from a temporary path containing spaces and Unicode: version, offline demo (three files/seven findings), JSON/SARIF/SBOM tool metadata, severity exit 1, missing-path exit 2, malformed-input exit 3 and existing explicit suppression configuration. Temporary installation cleanup is automatic. Four Python regressions passed for checksum tampering, unsafe paths/archive traversal and broken links. These maintainer checks execute only RepoSpect, never fixture hooks/scripts. Python/GoReleaser are not CLI runtime dependencies.

A read-only reusable package workflow now runs snapshots on three hosted OS families and is required before the existing draft-release job. Hosted runs for this batch are pending; other native targets remain experimental. No public release, artifact authenticity, full install/upgrade/uninstall support, quarantine/SmartScreen behavior, cancellation or 60-second onboarding result is claimed. Snapshots include uncommitted inputs; their commit-derived version is not provenance. P05 remains partial and P06 signing/provenance/SBOM remains open. See [installation and platform evidence](INSTALLATION.md) and [release gates](RELEASE_STRATEGY.md).

## Scan-report contract batch — RS-P04

Implemented versioned JSON schemas 1.1/1.2 and pinned OASIS SARIF 2.1.0 / CycloneDX 1.5 schema tests. Upstream schemas/licenses and SHA-256 digests are retained under `schemas/`; the test compiler rejects unregistered schema references, so validation cannot fetch URLs. The Apache-2.0 JSON Schema validator is pinned in go.mod/go.sum and imported only by tests. Runtime CLI builds still use only the standard library and RepoSpect packages.

Scan JSON 1.2 adds tool_version and fingerprint_version. CLI, JSON, SARIF and SBOM use the same release-injected version. The legacy 1.1 fixture remains validated and its finding fingerprints/occurrence IDs match current output. SARIF severity levels now distinguish notes; coverage/suppression records remain explicit. SBOM components are deduplicated and have deterministic opaque identities, ecosystem/version-expression properties and actual coverage metadata. Installed-version and dependency-relationship claims are deliberately omitted because inventory provenance cannot establish them yet.

All six renderers propagate write failures/short writes and reject missing/invalid finding ranges instead of panicking. Validation passed: unit/integration and race tests across eight packages, vet, pinned positive/negative schema cases, legacy fingerprint compatibility, deterministic repeated serialization, failed/partial coverage and hostile-metadata fixtures. A native release-ldflag build was also tested with an empty module cache and network provisioning disabled; schema validation adds no runtime dependency.

Compatibility and remaining work: strict JSON consumers must accept schema 1.2; SBOM consumers must read repospect:version-expression instead of the former component version field. Fingerprint algorithm stays version 1. Diff JSON is still unversioned (P13); resolved dependency relationships remain P19; packaging/signing/native distribution checks remain P05/P06. Full details and migration guidance: [REPORT_CONTRACTS.md](REPORT_CONTRACTS.md). This is local validation, not a released milestone or proof of detection accuracy.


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
