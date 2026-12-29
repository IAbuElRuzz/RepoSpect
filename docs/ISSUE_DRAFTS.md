# GitHub-ready issue drafts — not published

Duplicate check: all-state issue/PR collections returned empty on 2026-12-08. Recheck before publication. Issue bodies below are generated from [backlog.json](backlog.json); labels/milestones are proposals. No remote action is authorized by these drafts.

## RS-P01: Redact sensitive metadata

Labels: priority:P0, area:trust. Milestone: v0.1. Epic: Trust. Dependencies: Reviewed baseline; M1/M4.

Reports can disclose token-like filenames. Extend central output redaction to paths, labels, components, reasons and diagnostics while preserving opaque identity.

Evidence: internal/scanner/scanner.go: Safe, Engine.Scan; internal/reporting/report.go: Write; F01. Current state: Locally validated first batch: output metadata/diagnostic redaction and OSV metadata withholding; pattern limitations documented; not released.

Acceptance criteria:

- [ ] Synthetic canaries in filenames, script keys, package fields, suppression reasons and errors absent from all six formats
- [ ] Opaque graph references remain valid and redaction never changes policy classification

Validation: All-format canary matrix, malicious Unicode/control paths and unchanged benign golden reports.

Success measure: Zero known canary leaks. Risk: Missed encodings or identity collisions. Estimate: 3–6 days (Medium: reproduced path case; broad field audit needed).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P02: Reconcile all module coverage

Labels: priority:P0, area:correctness. Milestone: v0.1. Epic: Correctness. Dependencies: Reviewed baseline; M1.

A module can claim completed despite unprocessed input. Audit every legacy Complete=false path and skipped version; count eligible inputs and emit module reasons.

Evidence: pkg/findings/coverage.go: Issue; internal/scanner/scanner.go: buildGraph; internal/dependencies/osv.go: Check; F02/F03/F06. Current state: Locally validated first batch: reproduced module contradictions and graph-budget/OSV denominator gaps corrected; broader parser completeness remains scoped.

Acceptance criteria:

- [ ] Malformed package.json marks trace and dependency coverage partial
- [ ] Go replacements, script/edge limits and mixed OSV exact/range inputs have module-specific reasons and honest denominators
- [ ] Optional disabled OSV remains skipped without reducing local scan completeness

Validation: Regression cases for each producer plus aggregate/module invariant checks.

Success measure: Zero contradictory required-module outcomes in corpus. Risk: Changing exit/report expectations. Estimate: 3–5 days (High: concrete paths identified).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P03: Constrain simple-shell certainty

Labels: priority:P0, area:trace. Milestone: v0.1. Epic: Trace. Dependencies: RS-P02; M2 after M1.

Unsupported shell execution may appear fully analyzed. Test and correct current parser subset; mark inline interpreters, conditional cwd and unsupported grammar unresolved before adding syntax.

Evidence: internal/scanner/shell.go: parseShell, addShellCommands; F04/F05/F08. Current state: Locally validated first batch: conservative unsupported-syntax handling, dedicated regression tests and parser fuzz target; general shell semantics remain unsupported.

Acceptance criteria:

- [ ] sh -c/node -e/python -m unsupported forms record partial coverage
- [ ] Conditional cd, pipelines, quoting, comments and interpreter flags never create unjustified confirmed targets
- [ ] Dedicated parseShell tests and fuzz target cover supported/unresolved cases

Validation: Table-driven inert command/expected-edge tests; bounded fuzz; no interpreters launched.

Success measure: Zero known false-confirmed edges in supported subset. Risk: False confirmed edges and unsupported expansion. Estimate: 5–10 days (Medium: shell semantics are subtle).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P04: Validate machine reports and versions

Labels: priority:P0, area:contracts. Milestone: v0.1. Epic: Contracts. Dependencies: RS-P01, RS-P02; M1.

Consumers cannot rely on syntax-only tests. Pin report/SARIF/CycloneDX schemas; fix metadata/version/coverage; document fingerprint compatibility.

Evidence: internal/reporting/report.go: Write; internal/reporting/report_test.go: TestFormats; pkg/findings/findings.go. Current state: Locally validated scan-report batch: pinned schemas, tool/fingerprint versions, deduplicated inventory identities and coverage; diff contracts and resolved dependency relationships remain P13/P19.

Acceptance criteria:

- [ ] Offline validators accept every advertised report fixture against pinned schemas
- [ ] CLI and SARIF version match; SBOM names all supported inventory sources and does not imply resolution
- [ ] Identity algorithm and schema evolution documented with migration fixtures

Validation: Schema validation on benign/partial/empty/hostile reports and byte determinism checks.

Success measure: All advertised format fixtures validate. Risk: Consumer breakage. Estimate: 4–8 days (Medium: schema mismatch scope not fully measured).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P05: Validate release archives and installation

Labels: priority:P0, area:distribution. Milestone: v0.1. Epic: Distribution. Dependencies: RS-P01, RS-P02, RS-P03, RS-P04; M8.

No binary release exists. Exercise existing pinned GoReleaser config, package demo/docs and record native target status.

Evidence: .goreleaser.yaml; .github/workflows/package.yml; scripts/release_smoke.py; docs/INSTALLATION.md; docs/RELEASE_STRATEGY.md. Current state: Partial: six-target archives/checksums/links and local macOS amd64 plus hosted Linux amd64/macOS arm64/Windows amd64 smoke pass; manual installation and remaining native targets pending.

Acceptance criteria:

- [ ] Pinned GoReleaser check/snapshot succeeds and archives contain referenced docs/demo
- [ ] Six cross-builds pass; advertised runtime targets have native version/scan/install evidence or explicit experimental status
- [ ] Install/uninstall and prior-config upgrade checks recorded

Validation: Archive contents/checksum review and native smoke matrix without publishing.

Success measure: No broken advertised installation path. Risk: OS runner gaps and archive mismatch. Estimate: 4–7 days (Medium: native ARM access unknown).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P06: Authenticate release artifacts

Labels: priority:P0, area:distribution. Milestone: v0.1. Epic: Distribution. Dependencies: RS-P05; M8.

Checksums alone do not authenticate releases. Add verified signing/provenance/SBOM pipeline and offline verification instructions; compare clean builds.

Evidence: .goreleaser.yaml; .github/workflows/release.yml. Current state: Partial: release SBOMs and cold-cache binary comparisons pass locally and in three-OS CI; pinned signing/verifier pipeline configured; real tagged signature and offline tests pending.

Acceptance criteria:

- [ ] Archive digest, signature identity and provenance subject/commit verify
- [ ] Tamper and wrong-issuer tests fail; offline verification bundle documented
- [ ] RepoSpect release SBOM and two clean build comparison included

Validation: Isolated draft pipeline and independent artifact verification; human security review.

Success measure: Every published asset verifiable against declared identity. Risk: Incorrect issuer policy or secret exposure. Estimate: 4–8 days (Medium for configured GitHub OIDC identity; first tagged run and independent review pending).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P07: Make help, flags and summaries predictable

Labels: priority:P1, area:experience. Milestone: v0.1. Epic: Experience. Dependencies: RS-P02, RS-P04; M7 after M1.

First users misread help and partial scans. Consistent command parsing/help, delimiter, stderr diagnostics and concise confidence/coverage summary.

Evidence: cmd/repospect/main.go: run, diff; internal/reporting/report.go: Write; F11. Current state: Partial: `--` delimiter, flag ordering and command help fixed and locally tested; text review guidance and shell completions pending.

Acceptance criteria:

- [ ] All implemented commands discoverable; help exits 0
- [ ] Paths beginning with dash work with --; flags/errors consistent and machine stdout remains clean
- [ ] Text explains scope, confidence, impact and review next step; exit precedence documented
- [ ] Completion covers actual commands without running scanned content

Validation: CLI table tests including pipes, cancellation, Unicode and no-color output.

Success measure: Independent users interpret partial coverage correctly. Risk: Backward-incompatible arguments. Estimate: 3–6 days (Medium: avoid broad parser rewrite).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P08: Measure installation to useful result

Labels: priority:P1, area:activation. Milestone: v0.1. Epic: Activation. Dependencies: RS-P05, RS-P06, RS-P07, RS-P09; M8.

60-second objective is unverified. Observe voluntary cold-install sessions; package and explain inert demo.

Evidence: README.md; testdata/suspicious; DEVELOPER_EXPERIENCE.md. Current state: Demo exists, activation unmeasured.

Acceptance criteria:

- [ ] Record five attempted installations including failures and assistance
- [ ] Record elapsed time, OS/network/prerequisites and comprehension of one actual finding
- [ ] Report median/range and success count; never claim target met without data

Validation: Observed sessions using release candidate; no telemetry; redact feedback.

Success measure: Hypothesis: 4/5 independent completions and median ≤60 seconds. Risk: Small sample bias. Estimate: 2–4 days plus recruitment (Low: participant availability).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P09: Reconcile source and technical status

Labels: priority:P1, area:documentation. Milestone: v0.1. Epic: Documentation. Dependencies: Reviewed baseline; M1/M2/M8.

Roadmap proposes already existing foundations. Update existing authoritative roadmap/status/architecture with partial implementations and hosted validation.

Evidence: docs/ROADMAP.md; docs/IMPLEMENTATION_STATUS.md; docs/ARCHITECTURE.md; REPOSITORY_ASSESSMENT.md. Current state: Partial: roadmap/architecture/status reconciled during planning; README and broader example validation remain.

Acceptance criteria:

- [ ] M1 coverage/fingerprints/runner and M2 shell subset accurately described
- [ ] Hosted CI link recorded without claiming all six native targets
- [ ] Technical dependencies unchanged; README examples match actual command output

Validation: Source-symbol review, link checks and inert command transcript.

Success measure: No known contradicted baseline statements. Risk: Accidentally marking partial features complete. Estimate: 1–2 days (High: source evidence available).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P10: Create independent labeled corpus

Labels: priority:P1, area:validation. Milestone: v0.2 (smoke subset v0.1). Epic: Validation. Dependencies: RS-P02, RS-P03, RS-P04; M8.

Accuracy and graph quality are unknown. Version inert licensed fixtures, independent labels, holdout and metric harness.

Evidence: internal/scanner/scanner_test.go; BENCHMARK_STRATEGY.md. Current state: Regression tests only.

Acceptance criteria:

- [ ] Publish corpus composition/provenance/labels with adjudication record
- [ ] Measure finding and graph confusion counts plus coverage/determinism; undefined metrics labeled unavailable
- [ ] Holdout isolated from tuning; no real malware or secrets

Validation: Two-reviewer labeling and reproducible offline evaluator.

Success measure: Reproducible first measured baseline, no fabricated accuracy. Risk: Label leakage and biased samples. Estimate: 6–12 days plus second reviewer (Low: labeling/reviewer capacity unknown).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P11: Bound graph work and cancellation

Labels: priority:P1, area:hardening. Milestone: v0.2 (release blockers before v0.1). Epic: Hardening. Dependencies: RS-P02, RS-P03; M8.

Input bounds do not bound all graph work. Measure memory/CPU, enforce global budgets, add cancellation and hostile-path/process tests.

Evidence: internal/scanner/scanner.go; internal/scanner/shell.go; internal/scanner/trace.go; internal/revision/diff.go; F09. Current state: Partial bounds.

Acceptance criteria:

- [ ] Global command/node/edge budgets yield explicit partial coverage
- [ ] Cancellation interrupts graph work within measured bound
- [ ] Adversarial archives, Git config/attributes, path collisions and child cleanup tested

Validation: Profiler/resource harness, bounded fuzz and native platform tests.

Success measure: Documented bounded failure on hostile corpus. Risk: Platform process-tree behavior. Estimate: 5–10 days (Low: profiling needed).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P12: Explain a saved finding deterministically

Labels: priority:P2, area:experience. Milestone: v0.2. Epic: Experience. Dependencies: RS-P01, RS-P04; M7.

Users need readable evidence without rescanning or AI. Implement explain from explicit saved report and ID, schema validation and no hidden storage.

Evidence: cmd/repospect/main.go: explain branch. Current state: Unsupported command.

Acceptance criteria:

- [ ] Supported saved report explains evidence, confidence, limits and remediation offline
- [ ] Unknown ID/version and malformed report fail clearly
- [ ] No source caching/network/AI or authority inferred from report text

Validation: Saved-report hostile strings, unknown versions and deterministic output tests.

Success measure: Users explain one finding without author assistance. Risk: Stale/forged report content. Estimate: 2–4 days (Medium: contract dependency).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P13: Add reviewed baselines and introduced-finding policy

Labels: priority:P1, area:policy. Milestone: v0.3. Epic: Policy. Dependencies: RS-P02, RS-P04; M7 after M1.

Diff lacks suppression/policy integration. Version baseline with schema/tool/policy/snapshot; scoped expiry/reason suppressions and consistent diff policy.

Evidence: internal/revision/diff.go: Compare; cmd/repospect/main.go: diff. Current state: Snapshot diff and global suppressions only.

Acceptance criteria:

- [ ] Line movement does not create new findings; changed evidence and multiple occurrences remain visible
- [ ] Malformed/expired/untrusted baselines cannot suppress operational or coverage failures
- [ ] Rule/path/fingerprint suppressions have reason/owner/expiry and audit record

Validation: Inert two-revision integration tests, policy precedence and forged-baseline tests.

Success measure: Introduced finding review without repeated unchanged alerts. Risk: Baseline poisoning and identity churn. Estimate: 6–12 days (Medium: identity contracts exist but incomplete).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P14: Deliver reporting-first GitHub Action

Labels: priority:P1, area:integration. Milestone: v0.3. Epic: Integration. Dependencies: RS-P06, RS-P07, RS-P13; M7/M8.

CLI requires manual CI setup. Thin verified-binary wrapper with explicit report/enforce modes, artifacts and summaries.

Evidence: INTEGRATION_STRATEGY.md; .github/workflows/ci.yml is project CI only. Current state: Not implemented.

Acceptance criteria:

- [ ] Fork PR runs without secrets or target execution; default branch baseline remains trusted
- [ ] Outputs preserve 0/1/2/3 states and coverage; report mode nonblocking but honest
- [ ] SARIF upload handles permission restrictions; summaries bounded and escaped; no automatic comments

Validation: Inert hostile PR integration suite with install sentinel and token/permission review.

Success measure: Three consenting workflow pilots as hypothesis. Risk: Privileged PR execution or report injection. Estimate: 5–10 days (Medium: upstream permissions must be tested).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P15: Pilot pre-execution CLI/skill/hook review

Labels: priority:P1, area:agents. Milestone: v0.4. Epic: Agents. Dependencies: RS-P06, RS-P10, RS-P13; M7/M8.

Agents need evidence before proposed installs. Trusted user-installed adapter; deterministic decisions and original host approval preserved.

Evidence: AI_AGENT_INTEGRATION.md; cmd/repospect/main.go JSON output. Current state: Not implemented.

Acceptance criteria:

- [ ] Host/version matrix tested; no grant of new permissions or unconditional allow
- [ ] Error/timeout/unknown schema/required partial coverage returns review/deny per policy
- [ ] Changed relevant input invalidates cached result; repository instructions cannot override policy

Validation: Host integration tests for benign, injected, stale, denied and unavailable-scanner cases.

Success measure: Two voluntary recurring agent pilots, no approval bypass. Risk: Stale scans and ambiguous command mapping. Estimate: 5–10 days (Low: host compatibility changes).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P16: Evaluate read-only MCP facade

Labels: priority:P2, area:agents. Milestone: v0.4 optional. Epic: Agents. Dependencies: RS-P15; M1/M8.

Some clients need structured tool access. Single allowlisted local scan tool with bounded concurrency and cancellation.

Evidence: AI_AGENT_INTEGRATION.md. Current state: Not implemented.

Acceptance criteria:

- [ ] Allowlisted roots enforced against traversal/symlinks
- [ ] No execution/writes/network endpoint configuration from client inputs
- [ ] Structured schema/coverage and host approvals retained; separate install possible

Validation: MCP protocol, concurrency, path and redaction negative tests.

Success measure: Named client pilot prefers tool over CLI. Risk: Filesystem exfiltration and resource abuse. Estimate: 5–8 days (Low: pilot demand unknown).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P17: Establish disclosure and feedback ownership

Labels: priority:P1, area:community. Milestone: v0.1. Epic: Community. Dependencies: Reviewed baseline; M8.

No monitored private security channel. Maintainer chooses private channel and triage owners; improve install/false-positive feedback.

Evidence: SECURITY.md; CONTRIBUTING.md; .github/ISSUE_TEMPLATE. Current state: Templates exist; channel not established.

Acceptance criteria:

- [ ] Private test report acknowledged by responsible owner before advertising channel
- [ ] Public forms reject need for real credentials/malware; duplicate triage documented
- [ ] Support expectations and response targets match capacity

Validation: Maintainer-controlled channel verification and template review.

Success measure: Known disclosure owner and acknowledged test contact. Risk: Unmonitored reporting promise. Estimate: 1–3 days plus owner availability (Medium: requires maintainer decision).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P18: Add parser-backed JS/Python path evidence

Labels: priority:P1, area:trace. Milestone: v0.5. Epic: Trace. Dependencies: RS-P03, RS-P10, RS-P11; M2 after M1.

Literal references cannot explain language-level flow. Select static parser, implement small npm/JS paths first then Python; typed edges with unresolved states.

Evidence: internal/scanner/trace.go; docs/ROADMAP.md M2. Current state: Partial: JavaScript modules, calls and constant process launches from traced entry points; Python, TypeScript and an independent corpus pending.

Acceptance criteria:

- [ ] Published supported grammar and exact evidence for entry-to-command paths
- [ ] Comments do not become confirmed invocation; dynamic calls remain unresolved
- [ ] Parser dependencies require no inspected-code execution; license/safety review recorded

Validation: Held-out graph labels, parser fuzz and performance/resource comparison.

Success measure: Measured edge/path quality improvement on frozen corpus. Risk: False dataflow claims and parser resource cost. Estimate: 15–30 days per scoped language slice (Low: parser selection and grammar unknown).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P19: Improve inventory provenance and OSV completeness

Labels: priority:P1, area:dependencies. Milestone: v0.5. Epic: Dependencies. Dependencies: RS-P02, RS-P04, RS-P10; M3 after M1.

Declarations and resolved versions lack distinct representation. Add resolution/source metadata and dependency edges; then one demand-selected lockfile and offline advisory path.

Evidence: internal/scanner/inventory.go; internal/dependencies/osv.go. Current state: Partial npm/requirements/Go inventory.

Acceptance criteria:

- [ ] Declarations/resolutions/direct/transitive edges separate with source locations
- [ ] Pagination, unresolved versions and stale/unavailable advisory data explicit
- [ ] New lock format has benign/malformed fixtures and no package install

Validation: Pinned manifest corpus, injected OSV transport and offline network-denial tests.

Success measure: Every advertised dependency query has provenance/coverage. Risk: Resolver mismatch and stale DB. Estimate: 8–15 days per scoped slice (Low: chosen ecosystem unknown).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P20: Evaluate one specialized scanner adapter

Labels: priority:P2, area:adapters. Milestone: v0.5. Epic: Adapters. Dependencies: RS-P01, RS-P02, RS-P04, RS-P11; M1/M5.

Specialist coverage is costly to duplicate. Pilot Zizmor or secret scanner under reviewed static-only versioned adapter; choose one from demand.

Evidence: internal/toolrunner/runner.go; COMPETITIVE_ANALYSIS.md. Current state: Runner exists; adapters absent.

Acceptance criteria:

- [ ] Document exact binary/rule license/provenance and static-only behavior
- [ ] Repository config/plugins ignored; offline denied network, timeout/output/malformed data produce failed coverage
- [ ] Optional installation and independent CLI operation preserved

Validation: Fake-tool tests plus real pinned adapter integration under isolation.

Success measure: Named pilot gains useful findings without hidden execution. Risk: Tool plugins/config/network/process-tree escape. Estimate: 5–10 days per adapter (Low: upstream behavior needs audit).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P21: Trace selected sensitive source-to-sink relationships

Labels: priority:P2, area:credential-flow. Milestone: v0.6. Epic: Credential flow. Dependencies: RS-P01, RS-P18; M4 after M2.

Co-occurrence is not credential dataflow. Bound selected env/file sources and network sinks across supported parser calls.

Evidence: internal/scanner/rules.go: RS002/RS200; internal/scanner/trace.go. Current state: Lexical indicators only.

Acceptance criteria:

- [ ] Exposure versus supported flow versus co-occurrence separate
- [ ] Benign credential consumers and unreachable sinks tested
- [ ] No credential validation requests; values absent from every output

Validation: Independent positive/negative dataflow corpus and redaction/network tests.

Success measure: Measured flow precision/recall with limitations. Risk: Legitimate credential use misclassified. Estimate: 15–30 days per narrow flow slice (Low: parser readiness).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P22: Add semantic config and workflow-to-script analysis

Labels: priority:P2, area:infrastructure. Milestone: v0.6. Epic: Infrastructure. Dependencies: RS-P04, RS-P10, RS-P18; M5 after M1/M2 for correlation.

Lexical YAML/agent checks overgeneralize. Select Docker/Actions/agent schema from pilot demand; parse without providers/servers.

Evidence: internal/scanner/rules.go: RS007–RS011; docs/ROADMAP.md M5. Current state: Lexical rules only.

Acceptance criteria:

- [ ] Inherited permissions/multiline definitions correctly modeled
- [ ] Unresolved templates explicit; ordinary command definitions not inherently malicious
- [ ] No Terraform/Helm/MCP/server/generator execution

Validation: Versioned benign/unsafe config corpus and workflow-to-script edge tests.

Success measure: Lower false alarms on benign configurations. Risk: Template uncertainty and unsafe tools. Estimate: 10–20 days per config family (Low: inherited semantics scope).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P23: Evaluate local HTML evidence review

Labels: priority:P3, area:reporting. Milestone: v0.7 optional. Epic: Reporting. Dependencies: RS-P01, RS-P04, RS-P18; M7.

Large reports may be hard to navigate. Self-contained escaped accessible report after demand; graph filters optional.

Evidence: internal/reporting/report.go; DEVELOPER_EXPERIENCE.md. Current state: Not implemented.

Acceptance criteria:

- [ ] No remote assets/requests; restrictive CSP and escaped content
- [ ] Keyboard-accessible findings and uncertainty labels
- [ ] No automatic opening/execution of links or source content

Validation: Hostile report payload/render tests and observed review task.

Success measure: Pilot review task completes with fewer interpretation errors. Risk: XSS and external asset leakage. Estimate: 5–10 days (Low: user need unverified).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P24: Discover enterprise pilot minimum

Labels: priority:P3, area:enterprise. Milestone: v0.7 research. Epic: Enterprise. Dependencies: RS-P06, RS-P13; M8.

Enterprise requirements lack real users. Interview consenting pilots about offline policies, baselines and existing reporting; avoid service build.

Evidence: ENTERPRISE_READINESS.md. Current state: No pilot evidence.

Acceptance criteria:

- [ ] Named owner, repeat workflow, constraints and acceptance documented with consent
- [ ] Minimum feature set uses local CLI/export before management service
- [ ] No license/paywall change or unsupported compliance claim

Validation: Pilot walkthrough and offline deployment exercise.

Success measure: One repeatable intake workflow voluntarily confirmed. Risk: Premature infrastructure/business scope. Estimate: 3–5 days plus recruitment (Low: access to pilot owners).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

## RS-P25: Validate production claims independently

Labels: priority:P1, area:readiness. Milestone: v1.0 candidate. Epic: Readiness. Dependencies: RS-P10, RS-P11, RS-P14, RS-P15, RS-P24; M8 across advertised scope.

Passing code tests does not establish production trust. Independent security review, stable contracts, measured quality/resource budgets and validated upgrades.

Evidence: BENCHMARK_STRATEGY.md; RELEASE_STRATEGY.md; REPOSITORY_ASSESSMENT.md. Current state: Not production validated.

Acceptance criteria:

- [ ] Independent review blocking findings closed or accepted with explicit scoped mitigation
- [ ] Every advertised module has corpus/native/install/security gates; v1 compatibility/support policy documented
- [ ] Recurring real pilot value and reproducible metrics recorded; no accuracy claim beyond data

Validation: Independent review, release rehearsal, migration matrix and pilot sign-off.

Success measure: All advertised readiness gates met, date conditional. Risk: Unresolved review findings or unstable contracts. Estimate: 10–20 days plus external review lead time (Low: reviewer/capacity unknown).

Definition of done: Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

