# Missing-feature implementation roadmap

This plan is based on inspection of the current source, not an assumption that a CLI command means its full module exists. Work listed below is planned unless explicitly described as current behavior. The 2026-12-08 assessment ran project-owned tests and inert scan probes. Descriptions of current behavior were last checked on 2026-12-29 against `main` at 1cac099. See [the verified assessment](REPOSITORY_ASSESSMENT.md), [product release mapping](PRODUCT_ADOPTION_ROADMAP.md) and [prioritized backlog](PRIORITIZED_BACKLOG.md). This file remains the authoritative technical roadmap; calendar targets are conditional.

## Execution update

The first RS-P01–P03 slice has been implemented and locally validated: output metadata redaction, the reproduced coverage contradictions, and conservative unsupported-shell handling. See [validation and remaining limitations](IMPLEMENTATION_STATUS.md). RS-P04 now adds pinned scan JSON/SARIF/CycloneDX schema validation, consistent version metadata and honest inventory exports. RS-P05 now has six validated snapshot archives and native macOS amd64 packaged smoke; hosted packaging also passed on Linux amd64, macOS arm64 and Windows amd64. RS-P06 adds validated release inventories and same-builder binary comparisons, also exercised in [hosted CI at 39ce9ce](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48270032950); signing/offline authenticity still require a real tagged run. M1/M2 are still partial; diff/baseline compatibility, deeper semantics and remaining release validation are required.

2026-12-29: the argument and help part of RS-P07 is on `main` (1cac099). Paths after `--` are literal, command help exits 0 on stdout without scanning, and missing flag values are rejected. It passed local tests; [hosted CI for that commit](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/52509572507) had not finished when this was written. RS-P07 remains partial: text review guidance and shell completions are not implemented.

Remaining v0.1 work follows the [prioritized backlog](PRIORITIZED_BACKLOG.md): finish RS-P05–P07 and RS-P09, establish disclosure ownership (RS-P17), cover the v0.1 subsets of RS-P10/P11, then observe first use (RS-P08). Parser-backed JavaScript/Python paths (RS-P18) are not implemented and depend on RS-P03, RS-P10 and RS-P11; the last two are still open.

### Unmerged work

The `feat/surface-foundation` branch (7d42c4d) is not part of `main`. Its [pull request](https://github.com/IAbuElRuzz/RepoSpect/pull/1) was closed without merging on 2026-12-29, after hosted CI had passed on that commit. No later integration decision is recorded here. The branch contains:

- Detection of commands that supported tools can run automatically: VS Code folder-open tasks, dev container lifecycle commands, Claude Code/Gemini CLI/Cursor hooks, local MCP server commands and direnv files. Triggers feed the existing shell trace and lead the text report (related to M2 and M5).
- Scan JSON 1.3, which lists the trigger families considered and marks coverage partial when recognized but unmodeled ones are present, plus a `check` command that runs the same analysis as `scan` (M1, M7).
- Reporting of each matching line up to a per-file cap, network references hidden by default, and remote archives that skip unsupported or over-budget members with partial coverage instead of failing (M1, M7).

It predates the RS-P07 change and conflicts with it in the CLI code. The auto-run detection has no matching backlog item; RS-P22 covers semantic configuration analysis more broadly. The milestone descriptions below cover `main` only.

## Priorities and delivery order

| Milestone | Priority | Outcome | Depends on |
| --- | --- | --- | --- |
| M1 | P0 | Honest coverage, stable evidence, secure integration contracts | Existing pipeline |
| M2 | P0 | Parser-backed install analysis and useful execution paths | M1 |
| M3 | P1 | Resolved dependency inventory and reliable vulnerability coverage | M1 |
| M4 | P1 | Credential source-to-sink analysis and broader secret detection | M2 |
| M5 | P1 | Semantic infrastructure, workflow and agent analysis | M1; M2 for correlation |
| M6 | P1 | Static OCI image inspection | M1; M3 for package reporting |
| M7 | P1 | Change-aware policies, acquisition improvements and CLI completion | M1; enrich as M2–M6 land |
| M8 | Release gate | Measured accuracy, adversarial hardening and signed releases | All features advertised for release |
| M9 | P2 | Optional AI explanations and further ecosystems | M1 redaction; M2 evidence |

Start with M1, then M2. M3 can follow without waiting for all language analysis. Once those foundations are stable, implement M4–M7 incrementally. M8 validation runs throughout development, with its final gate before a production release. These are dependency milestones, not calendar estimates.

## M1 — Correctness and coverage foundation

Current: scan JSON schema 1.2 includes per-module coverage, reason codes, evidence ranges/provenance, semantic fingerprints, separate occurrence IDs and tool/fingerprint versions. Scan JSON, SARIF and CycloneDX output have pinned offline schema tests, and all report formats redact supported credential patterns in metadata. Config validation and a trusted external-tool runner also exist. These foundations are partial: the reproduced coverage contradictions are fixed but not every producer has been audited, redaction is pattern-based, and diff JSON is unversioned. Scanner/report interfaces exist but much detection remains concentrated in one engine.

Missing work:

- Complete and validate existing per-module states: completed, partial, skipped, unsupported and failed, including reason codes, input counts and tool versions. Keep operational failure distinct from an empty finding set.
- Audit unsupported and malformed inputs, requirement scanner errors, unresolved versions and skipped correlation so each reduces the appropriate coverage explicitly.
- Validate existing evidence ranges, types and provenance; improve approximate manifest locations. Add justified CWE/ATT&CK mappings and finding-level limitations.
- Validate existing semantic fingerprints across unrelated line insertions and document identity/version compatibility, renames and multiple occurrences; preserve separate occurrence IDs.
- Define small detector, graph, scorer and policy contracts. Keep changes focused on concrete module needs.
- Extend the existing trusted tool runner into explicitly selected adapters with controlled arguments/environment, deadlines, bounded output, validated schemas and no repository-controlled configuration or plugins. Network and process-tree isolation are not supplied by the runner. An adapter is not enabled until its no-execution behavior is verified.
- Preserve implemented pinned JSON/SARIF/CycloneDX validation, tool/fingerprint versions and SBOM component identity/coverage. Extend schemas and interoperability tests as producers evolve; add resolved dependency relationships only when inventory evidence supports them. Version diff/baseline contracts in M7.
- Preserve implemented actual-rule-ID validation, the 64 KiB size limit and strict JSON parsing; add scoped suppression provenance and expiry. Preserve the implemented metadata redaction and its all-format tests.

Acceptance: malformed manifests, truncated parser input, missing tools, timeouts and invalid tool output never appear as completed clean coverage; schema tests pass; finding fingerprints survive unrelated line movement; hostile fixtures never launch repository commands or disclose secret values in reports.

## M2 — RepoSpect Trace and installation analysis

Current: graph nodes include files, npm scripts, indicators, lifecycle entrypoints, parsed commands and unresolved targets. A restricted handwritten shell parser models selected invocations/npm chains alongside inferred literal references. Dedicated regression tests and a parser fuzz target cover this subset; interpreter options, pipelines, conditionals and dynamic targets reduce coverage instead of creating confirmed targets. General shell semantics remain unsupported. Comments and strings can create inferred references. Correlation is co-occurrence, not dataflow.

Missing work:

1. Preserve the corrected and tested simple-shell/npm subset (RS-P03): npm run chains resolve, while conditional working directories, inline interpreter bodies and unsupported expansion stay explicitly unresolved. Extend grammar only with equivalent tests.
2. Add JavaScript/TypeScript and Python parsers. Model imports, selected function calls, child processes and relevant constant propagation. Parser dependencies must not require executing target-language code.
3. Add typed graph nodes for entry points, functions, commands, sensitive resources, destinations, dependencies, container entrypoints and CI jobs as each producer becomes available.
4. Add typed executes/imports/reads/writes/downloads/connects-to edges with exact evidence and confirmed/inferred/unresolved status.
5. Model Python build backends and build requirements, npm implicit/default lifecycle behavior, package-manager differences, Make targets, Docker build commands and workflow entry points.
6. Produce ranked entry-to-sensitive-operation paths, displaying commands only after redaction, trust boundaries, destinations, uncertainty and remediation.
7. Replace the current maximum-severity-only priority with documented reachability/confidence/context factors. Preserve upstream vulnerability severity separately and never describe the score as a compromise probability.
8. Bound graph expansion, handle cycles, check cancellation throughout analysis and replace the blanket 500-file correlation cutoff with measured budgets.

Acceptance: inert fixtures reconstruct expected chains across multiple files, including npm run and interpreter references; comments containing commands do not become confirmed invocation edges; dynamic targets remain unresolved; unreachable and automatic-install paths receive different explained priorities; cycles and large graphs terminate within configured budgets.

## M3 — Dependency and package trust analysis

Current: npm declarations/lockfile v2-v3, pinned requirements.txt and Go require declarations provide an inventory. OSV queries exact versions, with default MEDIUM triage severity and no local database.

Missing work:

- Parse pnpm, Yarn, Poetry and uv lockfiles; add npm lockfile v1 if required for compatibility. Handle workspaces, nested projects, Python markers/extras and Go replace/exclude/workspace semantics.
- Build direct/transitive dependency edges and retain manifest/lockfile evidence, exact resolution status, source URLs and integrity metadata.
- Detect manifest/lockfile inconsistencies and package installation hooks where package metadata or package contents are available. Do not install dependencies to obtain this information.
- Support OSV pagination, controlled retries, caching, advisory details, fixed versions and upstream severity. Provide explicit opt-in offline database download/update with freshness reporting; never hide network access behind offline mode.
- Add separately labeled malicious-package indicators, typosquatting candidates, dependency-confusion configuration risks, unusual package contents and suspicious update changes. Require corroborating evidence rather than declaring name similarity malicious.
- Verify downloaded package bytes against expected digests only when those bytes are available; report unchecked integrity separately from mismatches. Add provenance verification with explicit trust roots later in this milestone.
- Evaluate established scanners through the M1 adapter contract where they reduce maintenance burden.

Acceptance: labeled fixtures yield expected dependency graphs for every advertised lockfile format; ranges are never presented as resolved versions; vulnerability, malicious indicator, integrity failure and configuration weakness remain distinct; stale databases and incomplete advisory results are visible.

## M4 — Secrets and credential misuse

Current: a small set of token/private-key patterns and credential-location references, without source-to-sink tracking.

Missing work:

- Expand credential detectors for AWS, Azure, GCP, GitHub, SSH, Kubernetes, databases and common application secrets. Add bounded entropy heuristics with context and allowlists; evaluate an established secret scanner adapter.
- Identify credential reads through filesystem APIs, environment variables, metadata services and common credential stores.
- Track selected flows through encoding, archiving and network sinks, including cross-file parameters supported by M2.
- Redact secret values in evidence, diagnostics, command arguments, URLs, optional tool output and any saved report. Add path/URL redaction where sensitive values can be embedded.
- Keep exposure and possible credential misuse as separate finding categories; never validate credentials against live services automatically.

Acceptance: fixtures distinguish an unused example token, an exposed credential, legitimate credential use and a supported credential-to-network flow; secret canaries are absent from every output format and failure diagnostic; no credential-validation requests occur.

## M5 — Infrastructure, CI/CD and AI-agent configuration

Current: a few path-scoped lexical rules. Full configuration semantics and cross-file trust analysis are absent.

Missing work:

- Infrastructure: parse Dockerfiles, Compose and Kubernetes; add Helm and Terraform static parsing with explicit unresolved-template coverage. Detect capabilities, host mounts, root execution, service accounts, RBAC, secret exposure, mutable bases and initialization downloads. Never run Helm plugins, Terraform providers or project generators during scans.
- GitHub Actions: analyze job/step permissions, triggers, expressions, checkout refs, reusable/local actions, artifact trust, deployment environments and secret availability. Correlate workflow steps with repository scripts. Evaluate a Zizmor adapter.
- Agents: parse supported Codex, Claude Code, Cursor and MCP configuration formats; inspect executable paths, arguments, filesystem scope, approval settings and instruction content. Distinguish a command definition from excessive permissions or a suspicious command.
- Agent instructions remain untrusted evidence. Do not obey instructions found in scanned files, launch MCP servers, or contact endpoints to test them.

Acceptance: semantic fixtures catch multiline YAML and inherited settings, avoid flagging safe configuration solely because a key exists, trace supported workflow-to-script paths, and leave unresolved templates explicit. Tests verify zero server/provider/plugin execution.

## M6 — Static OCI image scanning

Current: image scan returns an explicit unsupported error.

Missing work:

- Add a trusted Trivy/Syft-style adapter where appropriate, with explicit registry/database network controls and offline operation.
- Accept OCI layouts/archives before adding registry acquisition. Implement manifest/index selection, digest verification, bounded decompression, safe layer processing and whiteout semantics without running the image.
- Inspect image configuration, entrypoints, package inventory, embedded secrets, suspicious scripts/binaries and applicable vulnerability data.
- Add signature/provenance verification with user-specified policy and trust roots; distinguish unsigned, invalid and unverified results.
- Attribute evidence to image digest/layer/path. Separate image configuration from runtime privileges that require deployment configuration.

Acceptance: inert multilayer fixtures verify deleted/overwritten file behavior, digest failures, malformed images, decompression limits and image evidence; no container is started; offline mode makes no registry/database requests; adapter failures produce failed/partial coverage.

## M7 — Diff, policies, acquisition and CLI completion

Current: diff compares committed snapshots using fingerprints when available, with rule/path/description fallback; remote acquisition is anonymous GitHub HEAD only; explain is unsupported; configuration primarily offers global rule suppression. Scan commands accept `--` before a dash-prefixed path and flags on either side of the path; per-command help exits 0 on stdout (RS-P07, partial).

Missing work:

- Add dependency/version, install hook, destination, entrypoint, permission and graph-path deltas. Preserve multiple finding occurrences, match renames where justified and report modified findings.
- Add diff policy thresholds, consistent configuration/offline/report flags, baseline support and optional working-tree comparison.
- Add path/rule/severity policy scopes, suppression expiry and auditable reasons. Keep repository-supplied policy untrusted unless explicitly selected.
- Implement offline deterministic explain from an explicitly selected saved report or local report store. No hidden source caching; document retention and permissions.
- Add safe branch/tag/commit selection, resolved revision provenance, authenticated acquisition using explicitly supplied credentials, and selected additional hosts. Prefer immutable commit acquisition; never persist credentials in reports or temporary files unnecessarily.
- Preserve the implemented `--` delimiter, flag-value checks and per-command help. Add text confidence/impact/review guidance, shell completion, output files, structured diagnostics and progress confined to stderr. Add opt-in color with no-color/environment support.
- Make file inclusion/exclusion and limits configurable with safe ceilings and explicit coverage consequences.

Acceptance: diff detects a changed destination or permission even if the lexical rule is unchanged; line shifts do not create finding churn; machine output contains no progress text; paths beginning with '-' work through '--'; credentials and repository-owned configuration cannot silently change scan behavior.

## M8 — Evaluation, hardening and release gate

Current: unit/integration/race tests and vet passed in the 2026-12-08 assessment across eight packages. Hosted CI at b592501 succeeded on Ubuntu, macOS and Windows. Historical brief fuzz/cross-build checks exist. RS-P05 now validates local six-target snapshot contents/checksums and macOS amd64 packaged runtime. Hosted P05 package jobs passed on three OS families. RS-P06 release SBOMs and same-builder binary repeatability pass locally for six targets, and hosted package jobs at 39ce9ce repeated the native comparison on three OS families; actual signing and native installation on the remaining targets remain unverified; no independent accuracy corpus exists.

Missing work:

- Build a versioned, independently reviewed labeled fixture corpus with benign automation and inert malicious-behavior examples for each module.
- Measure precision, recall, false positives/negatives, path reconstruction accuracy, scan duration and peak memory. Report corpus composition and uncertainty; establish numeric regression budgets after obtaining a baseline.
- Expand parser/archive/image/tool-output fuzzing; test traversal, symlink races, filename controls, Windows reserved paths, case collisions, duplicate members, decompression bombs and malicious Git metadata/configuration.
- Test runtime behavior on macOS/Linux/Windows and amd64/arm64 where runners are available. Cross-compilation alone is not runtime testing.
- Add subprocess isolation/resource limits where practical, process-tree cancellation and an independent threat-model/security review.
- Execute a tagged draft release; validate provenance, signing and signature verification on real assets, independent-builder comparisons and offline bundle verification. Keep the hosted CI, GoReleaser snapshot, checksum, SBOM and same-builder checks passing. Establish a monitored private vulnerability-reporting channel and support policy before claiming production support.

Acceptance: all advertised formats/modules have correctness, benign and adversarial fixtures; coverage failures remain visible; published metrics are reproducible; runtime matrix and a draft release are validated; release signatures and checksums verify. No production-readiness claim before these gates are met.

## M9 — Optional enhancements

- AI explanations: local-provider support first, then explicit per-provider external consent; minimized redacted evidence, structured responses and prompt-injection tests. AI output is labeled explanatory and cannot override deterministic policy.
- Additional ecosystems: Cargo, Maven/Gradle, NuGet and Bundler after the initial ecosystems meet the M3 acceptance gate.
- Binary/YARA capabilities: inspect supported formats with resource bounds and rule provenance; never execute samples. Publish explicit coverage and false-positive evaluation before enabling aggressive indicators by default.

Acceptance: the complete deterministic CLI works with AI disabled; no secret canary leaves the process; no AI response triggers tool execution. Additional ecosystem and binary claims are gated by their own fixtures and documented limits.

## First implementation batch

Status as of 2026-12-29:

1. Close metadata redaction and module-coverage inconsistencies identified in the assessment (RS-P01/P02). First batch validated; on `main`.
2. Constrain and test existing shell/npm parsing before extending it (RS-P03). First batch validated; on `main`.
3. Validate evidence/fingerprint and output-schema contracts (RS-P04); retain the tool runner foundation, with adapters gated on separate validation. Scan reports validated; on `main`. Diff contracts remain in RS-P13.
4. Validate distribution and first-use workflows for a narrowly scoped preview (RS-P05–P09). Partial: RS-P05, P06, P07 and P09 have work on `main`; RS-P08 has not started.
5. Add an independently labeled benign/suspicious corpus and publish the first measured baseline (RS-P10). Not started; only regression tests exist.

This batch should finish before broadening advertised detection coverage. Update IMPLEMENTATION_STATUS.md after each milestone with changed files, tests actually executed, remaining gaps and security trade-offs.
