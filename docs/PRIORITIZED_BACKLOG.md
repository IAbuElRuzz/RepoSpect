# Prioritized engineering backlog — review draft

[backlog.json](backlog.json) is the authoritative work-item data. This file is its review view; [ISSUE_DRAFTS.md](ISSUE_DRAFTS.md) renders actionable local issue bodies. None is published. Preserve [technical M1–M9 dependencies](ROADMAP.md); [adoption roadmap](PRODUCT_ADOPTION_ROADMAP.md) owns conditional calendar windows.

Prioritization: qualitative impact versus effort. P0 blocks preview trust; P1 enables the next useful outcome; P2 expands after demand; P3 explores. Reach and adoption impact are hypotheses. Effort is focused engineer time excluding external review/recruitment. Capacity is unknown; do not sum estimates into a promised date. P01–P10 are the top-ten review set, not permission to implement all of them.

Epics correspond to each item's `epic`; labels and milestones are proposed, not GitHub settings. Dependencies are local backlog IDs until issues exist. Check all-state issues/PRs again before publication; on 2026-12-08 both collections were empty.

| ID | Task | Priority | Effort | Target | Depends on |
| --- | --- | --- | --- | --- | --- |
| RS-P01 | Redact sensitive metadata | P0 | 3–6 days | v0.1 | Baseline |
| RS-P02 | Reconcile all module coverage | P0 | 3–5 days | v0.1 | Baseline |
| RS-P03 | Constrain simple-shell certainty | P0 | 5–10 days | v0.1 | RS-P02 |
| RS-P04 | Validate machine reports and versions | P0 | 4–8 days | v0.1 | RS-P01, RS-P02 |
| RS-P05 | Validate release archives and installation | P0 | 4–7 days | v0.1 | RS-P01, RS-P02, RS-P03, RS-P04 |
| RS-P06 | Authenticate release artifacts | P0 | 4–8 days | v0.1 | RS-P05 |
| RS-P07 | Make help, flags and summaries predictable | P1 | 3–6 days | v0.1 | RS-P02, RS-P04 |
| RS-P08 | Measure installation to useful result | P1 | 2–4 days plus recruitment | v0.1 | RS-P05, RS-P06, RS-P07, RS-P09 |
| RS-P09 | Reconcile source and technical status | P1 | 1–2 days | v0.1 | Baseline |
| RS-P10 | Create independent labeled corpus | P1 | 6–12 days plus second reviewer | v0.2 (smoke subset v0.1) | RS-P02, RS-P03, RS-P04 |
| RS-P11 | Bound graph work and cancellation | P1 | 5–10 days | v0.2 (release blockers before v0.1) | RS-P02, RS-P03 |
| RS-P12 | Explain a saved finding deterministically | P2 | 2–4 days | v0.2 | RS-P01, RS-P04 |
| RS-P13 | Add reviewed baselines and introduced-finding policy | P1 | 6–12 days | v0.3 | RS-P02, RS-P04 |
| RS-P14 | Deliver reporting-first GitHub Action | P1 | 5–10 days | v0.3 | RS-P06, RS-P07, RS-P13 |
| RS-P15 | Pilot pre-execution CLI/skill/hook review | P1 | 5–10 days | v0.4 | RS-P06, RS-P10, RS-P13 |
| RS-P16 | Evaluate read-only MCP facade | P2 | 5–8 days | v0.4 optional | RS-P15 |
| RS-P17 | Establish disclosure and feedback ownership | P1 | 1–3 days plus owner availability | v0.1 | Baseline |
| RS-P18 | Add parser-backed JS/Python path evidence | P1 | 15–30 days per scoped language slice | v0.5 | RS-P03, RS-P10, RS-P11 |
| RS-P19 | Improve inventory provenance and OSV completeness | P1 | 8–15 days per scoped slice | v0.5 | RS-P02, RS-P04, RS-P10 |
| RS-P20 | Evaluate one specialized scanner adapter | P2 | 5–10 days per adapter | v0.5 | RS-P01, RS-P02, RS-P04, RS-P11 |
| RS-P21 | Trace selected sensitive source-to-sink relationships | P2 | 15–30 days per narrow flow slice | v0.6 | RS-P01, RS-P18 |
| RS-P22 | Add semantic config and workflow-to-script analysis | P2 | 10–20 days per config family | v0.6 | RS-P04, RS-P10, RS-P18 |
| RS-P23 | Evaluate local HTML evidence review | P3 | 5–10 days | v0.7 optional | RS-P01, RS-P04, RS-P18 |
| RS-P24 | Discover enterprise pilot minimum | P3 | 3–5 days plus recruitment | v0.7 research | RS-P06, RS-P13 |
| RS-P25 | Validate production claims independently | P1 | 10–20 days plus external review lead time | v1.0 candidate | RS-P10, RS-P11, RS-P14, RS-P15, RS-P24 |

## Detailed requirements

### RS-P01 — Redact sensitive metadata

- **Epic:** Trust
- **User problem:** Reports can disclose token-like filenames
- **User segment:** All users
- **Proposed solution:** Extend central output redaction to paths, labels, components, reasons and diagnostics while preserving opaque identity
- **Current implementation status:** Locally validated first batch: output metadata/diagnostic redaction and OSV metadata withholding; pattern limitations documented; not released
- **Evidence:** internal/scanner/scanner.go: Safe, Engine.Scan; internal/reporting/report.go: Write; F01
- **Expected adoption impact:** High: preserve privacy promise
- **Expected security impact:** High: prevent output disclosure
- **Estimate confidence:** Medium: reproduced path case; broad field audit needed
- **Technical dependencies:** M1/M4
- **Technical risk:** Missed encodings or identity collisions
- **Validation strategy:** All-format canary matrix, malicious Unicode/control paths and unchanged benign golden reports
- **Success metric:** Zero known canary leaks
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Synthetic canaries in filenames, script keys, package fields, suppression reasons and errors absent from all six formats
- Opaque graph references remain valid and redaction never changes policy classification

### RS-P02 — Reconcile all module coverage

- **Epic:** Correctness
- **User problem:** A module can claim completed despite unprocessed input
- **User segment:** All users
- **Proposed solution:** Audit every legacy Complete=false path and skipped version; count eligible inputs and emit module reasons
- **Current implementation status:** Locally validated first batch: reproduced module contradictions and graph-budget/OSV denominator gaps corrected; broader parser completeness remains scoped
- **Evidence:** pkg/findings/coverage.go: Issue; internal/scanner/scanner.go: buildGraph; internal/dependencies/osv.go: Check; F02/F03/F06
- **Expected adoption impact:** High: trustworthy interpretation
- **Expected security impact:** High: avoid false clean coverage
- **Estimate confidence:** High: concrete paths identified
- **Technical dependencies:** M1
- **Technical risk:** Changing exit/report expectations
- **Validation strategy:** Regression cases for each producer plus aggregate/module invariant checks
- **Success metric:** Zero contradictory required-module outcomes in corpus
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Malformed package.json marks trace and dependency coverage partial
- Go replacements, script/edge limits and mixed OSV exact/range inputs have module-specific reasons and honest denominators
- Optional disabled OSV remains skipped without reducing local scan completeness

### RS-P03 — Constrain simple-shell certainty

- **Epic:** Trace
- **User problem:** Unsupported shell execution may appear fully analyzed
- **User segment:** AI-assisted developers
- **Proposed solution:** Test and correct current parser subset; mark inline interpreters, conditional cwd and unsupported grammar unresolved before adding syntax
- **Current implementation status:** Locally validated first batch: conservative unsupported-syntax handling, dedicated regression tests and parser fuzz target; general shell semantics remain unsupported
- **Evidence:** internal/scanner/shell.go: parseShell, addShellCommands; F04/F05/F08
- **Expected adoption impact:** High: credible flagship behavior
- **Expected security impact:** High: remove misleading execution claims
- **Estimate confidence:** Medium: shell semantics are subtle
- **Technical dependencies:** M2 after M1
- **Technical risk:** False confirmed edges and unsupported expansion
- **Validation strategy:** Table-driven inert command/expected-edge tests; bounded fuzz; no interpreters launched
- **Success metric:** Zero known false-confirmed edges in supported subset
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- sh -c/node -e/python -m unsupported forms record partial coverage
- Conditional cd, pipelines, quoting, comments and interpreter flags never create unjustified confirmed targets
- Dedicated parseShell tests and fuzz target cover supported/unresolved cases

### RS-P04 — Validate machine reports and versions

- **Epic:** Contracts
- **User problem:** Consumers cannot rely on syntax-only tests
- **User segment:** Security/platform engineers
- **Proposed solution:** Pin report/SARIF/CycloneDX schemas; fix metadata/version/coverage; document fingerprint compatibility
- **Current implementation status:** Locally validated scan-report batch: pinned schemas, tool/fingerprint versions, deduplicated inventory identities and coverage; diff contracts and resolved dependency relationships remain P13/P19
- **Evidence:** internal/reporting/report.go: Write; internal/reporting/report_test.go: TestFormats; pkg/findings/findings.go
- **Expected adoption impact:** High: interoperable reports
- **Expected security impact:** High: accurate machine decisions
- **Estimate confidence:** Medium: schema mismatch scope not fully measured
- **Technical dependencies:** M1
- **Technical risk:** Consumer breakage
- **Validation strategy:** Schema validation on benign/partial/empty/hostile reports and byte determinism checks
- **Success metric:** All advertised format fixtures validate
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Offline validators accept every advertised report fixture against pinned schemas
- CLI and SARIF version match; SBOM names all supported inventory sources and does not imply resolution
- Identity algorithm and schema evolution documented with migration fixtures

### RS-P05 — Validate release archives and installation

- **Epic:** Distribution
- **User problem:** No binary release exists
- **User segment:** Individual developers
- **Proposed solution:** Exercise existing pinned GoReleaser config, package demo/docs and record native target status
- **Current implementation status:** Partial: six-target archives/checksums/links and local macOS amd64 plus hosted Linux amd64/macOS arm64/Windows amd64 smoke pass; manual installation and remaining native targets pending
- **Evidence:** .goreleaser.yaml; .github/workflows/package.yml; scripts/release_smoke.py; docs/INSTALLATION.md; docs/RELEASE_STRATEGY.md
- **Expected adoption impact:** High: remove Go prerequisite
- **Expected security impact:** Medium: reproducible install process
- **Estimate confidence:** Medium: native ARM access unknown
- **Technical dependencies:** M8
- **Technical risk:** OS runner gaps and archive mismatch
- **Validation strategy:** Archive contents/checksum review and native smoke matrix without publishing
- **Success metric:** No broken advertised installation path
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Pinned GoReleaser check/snapshot succeeds and archives contain referenced docs/demo
- Six cross-builds pass; advertised runtime targets have native version/scan/install evidence or explicit experimental status
- Install/uninstall and prior-config upgrade checks recorded

### RS-P06 — Authenticate release artifacts

- **Epic:** Distribution
- **User problem:** Checksums alone do not authenticate releases
- **User segment:** All users
- **Proposed solution:** Add verified signing/provenance/SBOM pipeline and offline verification instructions; compare clean builds
- **Current implementation status:** Partial: release SBOMs and cold-cache binary comparisons pass locally and in three-OS CI; pinned signing/verifier pipeline configured; real tagged signature and offline tests pending
- **Evidence:** .goreleaser.yaml; .github/workflows/release.yml
- **Expected adoption impact:** High: installer confidence
- **Expected security impact:** High: release-origin assurance
- **Estimate confidence:** Medium for configured GitHub OIDC identity; first tagged run and independent review pending
- **Technical dependencies:** M8
- **Technical risk:** Incorrect issuer policy or secret exposure
- **Validation strategy:** Isolated draft pipeline and independent artifact verification; human security review
- **Success metric:** Every published asset verifiable against declared identity
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Archive digest, signature identity and provenance subject/commit verify
- Tamper and wrong-issuer tests fail; offline verification bundle documented
- RepoSpect release SBOM and two clean build comparison included

### RS-P07 — Make help, flags and summaries predictable

- **Epic:** Experience
- **User problem:** First users misread help and partial scans
- **User segment:** Individual developers
- **Proposed solution:** Consistent command parsing/help, delimiter, stderr diagnostics and concise confidence/coverage summary
- **Current implementation status:** Partial: `--` delimiter, flag ordering and command help fixed and locally tested; text review guidance and shell completions pending
- **Evidence:** cmd/repospect/main.go: run, diff; internal/reporting/report.go: Write; F11
- **Expected adoption impact:** High: activation
- **Expected security impact:** Medium: prevent policy misuse
- **Estimate confidence:** Medium: avoid broad parser rewrite
- **Technical dependencies:** M7 after M1
- **Technical risk:** Backward-incompatible arguments
- **Validation strategy:** CLI table tests including pipes, cancellation, Unicode and no-color output
- **Success metric:** Independent users interpret partial coverage correctly
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- All implemented commands discoverable; help exits 0
- Paths beginning with dash work with --; flags/errors consistent and machine stdout remains clean
- Text explains scope, confidence, impact and review next step; exit precedence documented
- Completion covers actual commands without running scanned content

### RS-P08 — Measure installation to useful result

- **Epic:** Activation
- **User problem:** 60-second objective is unverified
- **User segment:** Individual/AI-assisted developers
- **Proposed solution:** Observe voluntary cold-install sessions; package and explain inert demo
- **Current implementation status:** Demo exists, activation unmeasured
- **Evidence:** README.md; testdata/suspicious; DEVELOPER_EXPERIENCE.md
- **Expected adoption impact:** High: validate adoption premise
- **Expected security impact:** Medium: users understand limits
- **Estimate confidence:** Low: participant availability
- **Technical dependencies:** M8
- **Technical risk:** Small sample bias
- **Validation strategy:** Observed sessions using release candidate; no telemetry; redact feedback
- **Success metric:** Hypothesis: 4/5 independent completions and median ≤60 seconds
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Record five attempted installations including failures and assistance
- Record elapsed time, OS/network/prerequisites and comprehension of one actual finding
- Report median/range and success count; never claim target met without data

### RS-P09 — Reconcile source and technical status

- **Epic:** Documentation
- **User problem:** Roadmap proposes already existing foundations
- **User segment:** All users/contributors
- **Proposed solution:** Update existing authoritative roadmap/status/architecture with partial implementations and hosted validation
- **Current implementation status:** Partial: roadmap/architecture/status reconciled during planning; README and broader example validation remain
- **Evidence:** docs/ROADMAP.md; docs/IMPLEMENTATION_STATUS.md; docs/ARCHITECTURE.md; REPOSITORY_ASSESSMENT.md
- **Expected adoption impact:** High: accurate product claims
- **Expected security impact:** Medium: avoid false capability claims
- **Estimate confidence:** High: source evidence available
- **Technical dependencies:** M1/M2/M8
- **Technical risk:** Accidentally marking partial features complete
- **Validation strategy:** Source-symbol review, link checks and inert command transcript
- **Success metric:** No known contradicted baseline statements
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- M1 coverage/fingerprints/runner and M2 shell subset accurately described
- Hosted CI link recorded without claiming all six native targets
- Technical dependencies unchanged; README examples match actual command output

### RS-P10 — Create independent labeled corpus

- **Epic:** Validation
- **User problem:** Accuracy and graph quality are unknown
- **User segment:** Security engineers/all users
- **Proposed solution:** Version inert licensed fixtures, independent labels, holdout and metric harness
- **Current implementation status:** Regression tests only
- **Evidence:** internal/scanner/scanner_test.go; BENCHMARK_STRATEGY.md
- **Expected adoption impact:** High: credible trust evidence
- **Expected security impact:** High: find false positives/negatives
- **Estimate confidence:** Low: labeling/reviewer capacity unknown
- **Technical dependencies:** M8
- **Technical risk:** Label leakage and biased samples
- **Validation strategy:** Two-reviewer labeling and reproducible offline evaluator
- **Success metric:** Reproducible first measured baseline, no fabricated accuracy
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Publish corpus composition/provenance/labels with adjudication record
- Measure finding and graph confusion counts plus coverage/determinism; undefined metrics labeled unavailable
- Holdout isolated from tuning; no real malware or secrets

### RS-P11 — Bound graph work and cancellation

- **Epic:** Hardening
- **User problem:** Input bounds do not bound all graph work
- **User segment:** Security/platform engineers
- **Proposed solution:** Measure memory/CPU, enforce global budgets, add cancellation and hostile-path/process tests
- **Current implementation status:** Partial bounds
- **Evidence:** internal/scanner/scanner.go; internal/scanner/shell.go; internal/scanner/trace.go; internal/revision/diff.go; F09
- **Expected adoption impact:** Medium: reliable scans
- **Expected security impact:** High: denial-of-service resistance
- **Estimate confidence:** Low: profiling needed
- **Technical dependencies:** M8
- **Technical risk:** Platform process-tree behavior
- **Validation strategy:** Profiler/resource harness, bounded fuzz and native platform tests
- **Success metric:** Documented bounded failure on hostile corpus
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Global command/node/edge budgets yield explicit partial coverage
- Cancellation interrupts graph work within measured bound
- Adversarial archives, Git config/attributes, path collisions and child cleanup tested

### RS-P12 — Explain a saved finding deterministically

- **Epic:** Experience
- **User problem:** Users need readable evidence without rescanning or AI
- **User segment:** All users
- **Proposed solution:** Implement explain from explicit saved report and ID, schema validation and no hidden storage
- **Current implementation status:** Unsupported command
- **Evidence:** cmd/repospect/main.go: explain branch
- **Expected adoption impact:** Medium: comprehension/retention
- **Expected security impact:** Medium: auditable explanation
- **Estimate confidence:** Medium: contract dependency
- **Technical dependencies:** M7
- **Technical risk:** Stale/forged report content
- **Validation strategy:** Saved-report hostile strings, unknown versions and deterministic output tests
- **Success metric:** Users explain one finding without author assistance
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Supported saved report explains evidence, confidence, limits and remediation offline
- Unknown ID/version and malformed report fail clearly
- No source caching/network/AI or authority inferred from report text

### RS-P13 — Add reviewed baselines and introduced-finding policy

- **Epic:** Policy
- **User problem:** Diff lacks suppression/policy integration
- **User segment:** Maintainers/platform teams
- **Proposed solution:** Version baseline with schema/tool/policy/snapshot; scoped expiry/reason suppressions and consistent diff policy
- **Current implementation status:** Snapshot diff and global suppressions only
- **Evidence:** internal/revision/diff.go: Compare; cmd/repospect/main.go: diff
- **Expected adoption impact:** High: recurring workflow
- **Expected security impact:** High: prevent hidden new risk
- **Estimate confidence:** Medium: identity contracts exist but incomplete
- **Technical dependencies:** M7 after M1
- **Technical risk:** Baseline poisoning and identity churn
- **Validation strategy:** Inert two-revision integration tests, policy precedence and forged-baseline tests
- **Success metric:** Introduced finding review without repeated unchanged alerts
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Line movement does not create new findings; changed evidence and multiple occurrences remain visible
- Malformed/expired/untrusted baselines cannot suppress operational or coverage failures
- Rule/path/fingerprint suppressions have reason/owner/expiry and audit record

### RS-P14 — Deliver reporting-first GitHub Action

- **Epic:** Integration
- **User problem:** CLI requires manual CI setup
- **User segment:** Maintainers/platform teams
- **Proposed solution:** Thin verified-binary wrapper with explicit report/enforce modes, artifacts and summaries
- **Current implementation status:** Not implemented
- **Evidence:** INTEGRATION_STRATEGY.md; .github/workflows/ci.yml is project CI only
- **Expected adoption impact:** High: recurring adoption
- **Expected security impact:** High if least-privilege boundary holds
- **Estimate confidence:** Medium: upstream permissions must be tested
- **Technical dependencies:** M7/M8
- **Technical risk:** Privileged PR execution or report injection
- **Validation strategy:** Inert hostile PR integration suite with install sentinel and token/permission review
- **Success metric:** Three consenting workflow pilots as hypothesis
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Fork PR runs without secrets or target execution; default branch baseline remains trusted
- Outputs preserve 0/1/2/3 states and coverage; report mode nonblocking but honest
- SARIF upload handles permission restrictions; summaries bounded and escaped; no automatic comments

### RS-P15 — Pilot pre-execution CLI/skill/hook review

- **Epic:** Agents
- **User problem:** Agents need evidence before proposed installs
- **User segment:** AI-assisted developers
- **Proposed solution:** Trusted user-installed adapter; deterministic decisions and original host approval preserved
- **Current implementation status:** Not implemented
- **Evidence:** AI_AGENT_INTEGRATION.md; cmd/repospect/main.go JSON output
- **Expected adoption impact:** High hypothesis: beachhead channel
- **Expected security impact:** High: avoid bypass and prompt injection
- **Estimate confidence:** Low: host compatibility changes
- **Technical dependencies:** M7/M8
- **Technical risk:** Stale scans and ambiguous command mapping
- **Validation strategy:** Host integration tests for benign, injected, stale, denied and unavailable-scanner cases
- **Success metric:** Two voluntary recurring agent pilots, no approval bypass
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Host/version matrix tested; no grant of new permissions or unconditional allow
- Error/timeout/unknown schema/required partial coverage returns review/deny per policy
- Changed relevant input invalidates cached result; repository instructions cannot override policy

### RS-P16 — Evaluate read-only MCP facade

- **Epic:** Agents
- **User problem:** Some clients need structured tool access
- **User segment:** AI-assisted developers
- **Proposed solution:** Single allowlisted local scan tool with bounded concurrency and cancellation
- **Current implementation status:** Not implemented
- **Evidence:** AI_AGENT_INTEGRATION.md
- **Expected adoption impact:** Medium, unvalidated demand
- **Expected security impact:** Medium, adds exposure surface
- **Estimate confidence:** Low: pilot demand unknown
- **Technical dependencies:** M1/M8
- **Technical risk:** Filesystem exfiltration and resource abuse
- **Validation strategy:** MCP protocol, concurrency, path and redaction negative tests
- **Success metric:** Named client pilot prefers tool over CLI
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Allowlisted roots enforced against traversal/symlinks
- No execution/writes/network endpoint configuration from client inputs
- Structured schema/coverage and host approvals retained; separate install possible

### RS-P17 — Establish disclosure and feedback ownership

- **Epic:** Community
- **User problem:** No monitored private security channel
- **User segment:** All users/contributors
- **Proposed solution:** Maintainer chooses private channel and triage owners; improve install/false-positive feedback
- **Current implementation status:** Templates exist; channel not established
- **Evidence:** SECURITY.md; CONTRIBUTING.md; .github/ISSUE_TEMPLATE
- **Expected adoption impact:** High: trust/contribution
- **Expected security impact:** High: responsible vulnerability handling
- **Estimate confidence:** Medium: requires maintainer decision
- **Technical dependencies:** M8
- **Technical risk:** Unmonitored reporting promise
- **Validation strategy:** Maintainer-controlled channel verification and template review
- **Success metric:** Known disclosure owner and acknowledged test contact
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Private test report acknowledged by responsible owner before advertising channel
- Public forms reject need for real credentials/malware; duplicate triage documented
- Support expectations and response targets match capacity

### RS-P18 — Add parser-backed JS/Python path evidence

- **Epic:** Trace
- **User problem:** Literal references cannot explain language-level flow
- **User segment:** Security/AI-assisted developers
- **Proposed solution:** Select static parser, implement small npm/JS paths first then Python; typed edges with unresolved states
- **Current implementation status:** Partial: JavaScript modules, calls and constant process launches from traced entry points; Python, TypeScript and an independent corpus pending
- **Evidence:** internal/scanner/trace.go; docs/ROADMAP.md M2
- **Expected adoption impact:** High hypothesis: flagship value
- **Expected security impact:** High if precision validated
- **Estimate confidence:** Low: parser selection and grammar unknown
- **Technical dependencies:** M2 after M1
- **Technical risk:** False dataflow claims and parser resource cost
- **Validation strategy:** Held-out graph labels, parser fuzz and performance/resource comparison
- **Success metric:** Measured edge/path quality improvement on frozen corpus
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Published supported grammar and exact evidence for entry-to-command paths
- Comments do not become confirmed invocation; dynamic calls remain unresolved
- Parser dependencies require no inspected-code execution; license/safety review recorded

### RS-P19 — Improve inventory provenance and OSV completeness

- **Epic:** Dependencies
- **User problem:** Declarations and resolved versions lack distinct representation
- **User segment:** Developers/security engineers
- **Proposed solution:** Add resolution/source metadata and dependency edges; then one demand-selected lockfile and offline advisory path
- **Current implementation status:** Partial npm/requirements/Go inventory
- **Evidence:** internal/scanner/inventory.go; internal/dependencies/osv.go
- **Expected adoption impact:** Medium: useful dependency context
- **Expected security impact:** High: honest vulnerability scope
- **Estimate confidence:** Low: chosen ecosystem unknown
- **Technical dependencies:** M3 after M1
- **Technical risk:** Resolver mismatch and stale DB
- **Validation strategy:** Pinned manifest corpus, injected OSV transport and offline network-denial tests
- **Success metric:** Every advertised dependency query has provenance/coverage
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Declarations/resolutions/direct/transitive edges separate with source locations
- Pagination, unresolved versions and stale/unavailable advisory data explicit
- New lock format has benign/malformed fixtures and no package install

### RS-P20 — Evaluate one specialized scanner adapter

- **Epic:** Adapters
- **User problem:** Specialist coverage is costly to duplicate
- **User segment:** Security/platform teams
- **Proposed solution:** Pilot Zizmor or secret scanner under reviewed static-only versioned adapter; choose one from demand
- **Current implementation status:** Runner exists; adapters absent
- **Evidence:** internal/toolrunner/runner.go; COMPETITIVE_ANALYSIS.md
- **Expected adoption impact:** Medium uncertain
- **Expected security impact:** Medium/high with safe boundary
- **Estimate confidence:** Low: upstream behavior needs audit
- **Technical dependencies:** M1/M5
- **Technical risk:** Tool plugins/config/network/process-tree escape
- **Validation strategy:** Fake-tool tests plus real pinned adapter integration under isolation
- **Success metric:** Named pilot gains useful findings without hidden execution
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Document exact binary/rule license/provenance and static-only behavior
- Repository config/plugins ignored; offline denied network, timeout/output/malformed data produce failed coverage
- Optional installation and independent CLI operation preserved

### RS-P21 — Trace selected sensitive source-to-sink relationships

- **Epic:** Credential flow
- **User problem:** Co-occurrence is not credential dataflow
- **User segment:** Security engineers
- **Proposed solution:** Bound selected env/file sources and network sinks across supported parser calls
- **Current implementation status:** Lexical indicators only
- **Evidence:** internal/scanner/rules.go: RS002/RS200; internal/scanner/trace.go
- **Expected adoption impact:** Medium uncertain
- **Expected security impact:** High: more relevant evidence
- **Estimate confidence:** Low: parser readiness
- **Technical dependencies:** M4 after M2
- **Technical risk:** Legitimate credential use misclassified
- **Validation strategy:** Independent positive/negative dataflow corpus and redaction/network tests
- **Success metric:** Measured flow precision/recall with limitations
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Exposure versus supported flow versus co-occurrence separate
- Benign credential consumers and unreachable sinks tested
- No credential validation requests; values absent from every output

### RS-P22 — Add semantic config and workflow-to-script analysis

- **Epic:** Infrastructure
- **User problem:** Lexical YAML/agent checks overgeneralize
- **User segment:** Maintainers/AI-assisted developers
- **Proposed solution:** Select Docker/Actions/agent schema from pilot demand; parse without providers/servers
- **Current implementation status:** Lexical rules only
- **Evidence:** internal/scanner/rules.go: RS007–RS011; docs/ROADMAP.md M5
- **Expected adoption impact:** Medium: reduce noise
- **Expected security impact:** High: precise trust boundaries
- **Estimate confidence:** Low: inherited semantics scope
- **Technical dependencies:** M5 after M1/M2 for correlation
- **Technical risk:** Template uncertainty and unsafe tools
- **Validation strategy:** Versioned benign/unsafe config corpus and workflow-to-script edge tests
- **Success metric:** Lower false alarms on benign configurations
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Inherited permissions/multiline definitions correctly modeled
- Unresolved templates explicit; ordinary command definitions not inherently malicious
- No Terraform/Helm/MCP/server/generator execution

### RS-P23 — Evaluate local HTML evidence review

- **Epic:** Reporting
- **User problem:** Large reports may be hard to navigate
- **User segment:** Security engineers
- **Proposed solution:** Self-contained escaped accessible report after demand; graph filters optional
- **Current implementation status:** Not implemented
- **Evidence:** internal/reporting/report.go; DEVELOPER_EXPERIENCE.md
- **Expected adoption impact:** Medium unvalidated
- **Expected security impact:** Medium: understandable uncertainty
- **Estimate confidence:** Low: user need unverified
- **Technical dependencies:** M7
- **Technical risk:** XSS and external asset leakage
- **Validation strategy:** Hostile report payload/render tests and observed review task
- **Success metric:** Pilot review task completes with fewer interpretation errors
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- No remote assets/requests; restrictive CSP and escaped content
- Keyboard-accessible findings and uncertainty labels
- No automatic opening/execution of links or source content

### RS-P24 — Discover enterprise pilot minimum

- **Epic:** Enterprise
- **User problem:** Enterprise requirements lack real users
- **User segment:** Enterprise platform owners
- **Proposed solution:** Interview consenting pilots about offline policies, baselines and existing reporting; avoid service build
- **Current implementation status:** No pilot evidence
- **Evidence:** ENTERPRISE_READINESS.md
- **Expected adoption impact:** Unknown until pilot
- **Expected security impact:** Medium: deployment fit
- **Estimate confidence:** Low: access to pilot owners
- **Technical dependencies:** M8
- **Technical risk:** Premature infrastructure/business scope
- **Validation strategy:** Pilot walkthrough and offline deployment exercise
- **Success metric:** One repeatable intake workflow voluntarily confirmed
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Named owner, repeat workflow, constraints and acceptance documented with consent
- Minimum feature set uses local CLI/export before management service
- No license/paywall change or unsupported compliance claim

### RS-P25 — Validate production claims independently

- **Epic:** Readiness
- **User problem:** Passing code tests does not establish production trust
- **User segment:** All users/enterprise pilots
- **Proposed solution:** Independent security review, stable contracts, measured quality/resource budgets and validated upgrades
- **Current implementation status:** Not production validated
- **Evidence:** BENCHMARK_STRATEGY.md; RELEASE_STRATEGY.md; REPOSITORY_ASSESSMENT.md
- **Expected adoption impact:** High after recurring value established
- **Expected security impact:** High: sustained trust
- **Estimate confidence:** Low: reviewer/capacity unknown
- **Technical dependencies:** M8 across advertised scope
- **Technical risk:** Unresolved review findings or unstable contracts
- **Validation strategy:** Independent review, release rehearsal, migration matrix and pilot sign-off
- **Success metric:** All advertised readiness gates met, date conditional
- **Definition of done:** Acceptance criteria demonstrated; focused tests and relevant security/installation checks pass; limits and user documentation updated; reviewer records evidence. Code existence alone is insufficient.

Acceptance criteria:

- Independent review blocking findings closed or accepted with explicit scoped mitigation
- Every advertised module has corpus/native/install/security gates; v1 compatibility/support policy documented
- Recurring real pilot value and reproducible metrics recorded; no accuracy claim beyond data

## Deferred or excluded scope

- **RS-D01 OCI image inspection (M6):** Defer until a named pilot; preserve M1 and M3 dependencies. Start bounded OCI layouts/archives and reviewed Syft/Trivy adapter; never run image. Gate if resumed: Digest/whiteout/path/decompression fixtures, offline/no-container-execution tests and image-specific evidence.
- **RS-D02 Optional AI explanations (M9):** Defer until deterministic evidence is validated; local-first, consent for external provider. Gate if resumed: No policy override, no secret transmission, prompt-injection tests; CLI works fully without AI.
- **RS-D03 Additional ecosystems:** pnpm/Yarn/Poetry/uv, Cargo and others chosen by pilot demand under M3/M9; no simultaneous blanket promise. Gate if resumed: Resolution/provenance/malformed/unsupported fixtures per advertised format.
- **RS-D04 Proprietary dashboards, mandatory telemetry, target execution, live credential validation:** Exclude from current scope. Business model/license changes require separate decision. Gate if resumed: No such dependency or behavior introduced.
