# Repository assessment and review report

Assessment date: 2026-12-08. Baseline: `b5925011b44cbe75ba1c4fa0fae22e3e56f3a0f5`; initially clean worktree, 54 tracked files, two commits. Stage 1 analysis and Stage 2 planning complete; Stage 3 review pending. No feature implementation, branch change, commit, push, issue publication or release was performed.

## Executive assessment

RepoSpect is a functioning early security CLI with useful local inspection, an unusually explicit threat model, bounded acquisition and multiple report formats. It is not yet a trustworthy unattended execution gate. Existing M1 foundations and limited shell parsing exceed the documentation, while privacy/coverage correctness and release packaging lag the product ambition. Recommend a narrow npm-oriented developer preview, followed by measured accuracy and then CI/agent integration. Overall adoption readiness is **3/10**, an evidence-based planning judgment, not a security certification or product accuracy score.

## Scope and evidence

Reviewed all Go implementation/test files in cmd/internal/pkg, rules, the inert three-file testdata tree, all listed governance and technical Markdown, Makefile, module, release configuration, workflows/templates and Git history. Inspected asset provenance and existing demo references; brand imagery was not used as capability evidence. No AGENTS.md was found in the repository or the searched PersonalWork tree. Source has no external Go module dependencies. `75aa973` introduced the entire implementation, including coverage/toolrunner/shell foundations; `b592501` increased test-helper timeouts for race instrumentation and disabled CI matrix fail-fast. The history does not support a longer incremental product-validation narrative.

GitHub read-only checks returned empty all-state [issues](https://api.github.com/repos/IAbuElRuzz/RepoSpect/issues?state=all&per_page=100), [pull requests](https://api.github.com/repos/IAbuElRuzz/RepoSpect/pulls?state=all&per_page=100) and [releases](https://api.github.com/repos/IAbuElRuzz/RepoSpect/releases?per_page=100). Thus no duplicate issue was found on this date; repeat the check before publishing drafts. The [current CI run](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/42380709383) succeeded on Ubuntu, macOS and Windows jobs with vet, race tests and build. The initial run failed; the subsequent history fixes a race-helper timeout. Hosted job metadata establishes three OS jobs, not native execution of all six distribution targets.

## Validation performed

Reviewed tests before execution: temporary local fixtures; Git init/commit/archive in temporary repositories; a project test executable as subprocess helper; injected OSV HTTP transport. Fixture JS/shell files were read only and never executed. Used local Go **1.27.4 darwin/amd64**, `GOTOOLCHAIN=local`, `GOPROXY=off`, and temporary cache paths; no project dependency installation. `go test -race -cover ./...`, `go vet ./...` and native build passed. A harmless Go module cache write warning occurred on build; build still exited 0. No six-platform native installation, release snapshot, live OSV or remote acquisition test was performed during this assessment.

| Package | Statement coverage in this run |
| --- | ---: |
| cmd/repospect | 44.9% |
| internal/acquisition | 54.6% |
| internal/dependencies | 78.1% |
| internal/reporting | 96.5% |
| internal/revision | 73.6% |
| internal/scanner | 71.0% |
| internal/toolrunner | 88.9% |
| pkg/findings | 32.9% |

These percentages measure exercised statements, not security accuracy. Reporting's high coverage still lacks schema validation. Scanning the included demo returned exit 0, 3 files, 7 findings and 13 edges. Repeated invocation is not a first-user installation timing study; the 60-second objective remains unmeasured.

## Verified gaps and risks

| ID | Fact and reproducer / evidence | Impact and proposed disposition |
| --- | --- | --- |
| F01 | A file named `ghp_` + 36 synthetic `a` characters + `.txt`, containing `plain`, is preserved in JSON graph labels. `scanner.Safe` strips control characters but does not redact secret patterns | Report metadata can disclose credential-like strings. No real credential used. P01/P0 before preview; test all report and diagnostic fields |
| F02 | `{invalid` in package.json gives overall incomplete/trace partial, but dependencies says completed with inputs=1, analyzed=0. `buildGraph` only issues a trace error | Consumers trusting module status can misunderstand coverage. P02/P0 |
| F03 | go.mod with a replace directive makes complete=false but all required module records remain completed, dependencies 0/0 | Legacy boolean-only paths bypass structured coverage. P02/P0 |
| F04 | `x.sh` containing `sh -c "echo harmless"` gives complete=true and trace completed 0/0. `addShellCommands` sets targetIndex=-1 without recording unresolved inline execution | Unsupported analysis silently appears covered. P03/P0, add specific parser tests |
| F05 | `cd absent || node b.js` with root b.js resolves using the absent directory and produces unknown rather than the root target. `parseShell` collapses operators and addShellCommands updates base unconditionally | Control-flow/cwd semantics are incomplete; downgrade or model them explicitly, never claim runtime invocation. P03 |
| F06 | OSV Check skips nonmatching versions; if at least one exact query exists, module counts exclude skipped ranges and may remain completed. Source: exact regex/filter, module Inputs=len(queries) | Requested vulnerability coverage lacks a denominator for unchecked dependencies. Source-verified; mixed-version transport reproduction remains to add. P02/P19 |
| F07 | `TestFormats` checks valid JSON/nonempty output only. SARIF tool version is hardcoded; SBOM coverage says npm/Go only despite Python support and omits richer identity/coverage | Serialization is not standard conformance. P04 |
| F08 | `shell.go` has no dedicated tests; existing FuzzCommandReference targets the lexical helper, not parseShell | Parser uncertainty and execution-edge regressions lack direct protection. P03/P10 |
| F09 | Context checks exist during discovery/per-file rules but not inside shell graph/correlation loops; retained file contents and graphs allocate beyond byte limits; shell graph limits are per input, not one global bound | Resource exhaustion and slow cancellation require measurement and bounds. Source-reviewed risk, not a proven exploit. P11 |
| F10 | `toolrunner.Run` restricts executable path/environment/cwd/output/time but supplies no OS network or process-tree sandbox; no scanner adapter uses it today | Foundation is partial; adapters require their own static-only guarantees and security tests. P20 |
| F11 | `scan --help` exits 2; argument reordering lacks reliable `--`; top help omits diff/version; diff lacks thresholds/config/baselines | Onboarding and CI friction. P07/P13 |
| F12 | No release assets, signing/provenance or native archive install checks; GoReleaser absent locally | Source-build barrier and unverified release experience. P05/P06/P08 |
| F13 | SECURITY.md has no established monitored private contact; CONTRIBUTING is brief; no external feedback corpus exists | Trust/community readiness gap, not evidence of absent interest. P17 |

Additional source facts: lexical matching reports only the first rule match per file; comments and strings are analyzed; RS011 flags ordinary agent command definitions at HIGH; risk is maximum severity ×20 (max 80, displayed /100), not probability. Suppressions affect correlation input and can remove a higher-level finding. Graph relationships use `unknown` as well as `confirmed/inferred`; contracts should define this vocabulary. `jsonLine` finds a key by text search, so exact JSON source location is not parser-backed. Fingerprints include path and normalized full matching line; renames or changed context can change identity. No finding/graph accuracy measurements exist.

## Implementation beyond documentation

`pkg/findings/coverage.go` supplies module states, bounded issues, suppression records, Normalize and semantic Identify. `findings.go` supplies evidence ranges/provenance/fingerprint; scanner emits schema 1.1. `main.go` bounds config to 64 KiB, rejects unknown/trailing JSON and validates actual local rule IDs. `toolrunner` exists with tested timeout/output/environment handling. `shell.go` recognizes a simple command subset, lifecycle entrypoints and npm script chains. Revision Compare uses fingerprints when present. Existing ROADMAP/ARCHITECTURE/IMPLEMENTATION_STATUS statements describing these as entirely absent are stale. Hosted CI is now verified successful, contrary to old status prose. The planning update reconciles technical ROADMAP, ARCHITECTURE and IMPLEMENTATION_STATUS with these differences without marking M1/M2 complete.

## Maturity rubric and next level

Rubric: 0 absent, 1–2 prototype/configuration only, 3–4 useful preview with material validation gaps, 5–6 repeated validated workflows, 7–8 measured reliable adoption, 9–10 independently reviewed stable operation and sustained evidence. Scores are ordinal judgments; no arithmetic aggregate or implied precision.

| Dimension | Score /10 | Evidence and criterion | Required for next level |
| --- | ---: | --- | --- |
| Core functionality | 5 | Local scan/trace/deps/diff operate and tests pass; no general semantic tracing | Close F02–F05 and demonstrate supported paths in a corpus |
| Architecture | 5 | Focused Go packages, no external dependencies, explicit models; scanner.go still mixes inventory/graph/rules | Introduce tested narrow parser/coverage boundaries when needed and global graph budgets |
| Security | 4 | os.Root, bounded archives, controlled Git, explicit config; F01/F09 remain | All-format metadata redaction and adversarial budget/cancellation tests |
| Detection accuracy | 2 | Deterministic indicators and small benign tests; no independent labels | Publish reproducible labeled confusion counts and graph measurements |
| Testing | 5 | Eight tested packages, race/vet, three-OS hosted CI; shell/schema gaps | Parser contract and standards validation plus advertised-platform install checks |
| Documentation | 5 | Strong caveats/threat model; inaccurate implementation status | Reconcile source facts, executable examples and first-user feedback |
| Distribution | 2 | Cross-platform GoReleaser definition, source build; zero releases | Verified draft archives and native installation evidence |
| Developer experience | 4 | Useful remediation and formats; help exit/flags and Go install barrier | Consistent help and observed independent first scans |
| Integration readiness | 3 | JSON/SARIF/diff foundation; no stable baseline/Action/MCP | Validated schemas and one safe reporting-only CI pilot |
| Community readiness | 3 | Apache license, issue/PR templates, contribution guide | Monitored disclosure, triage ownership and voluntary installer cohort |
| Enterprise readiness | 2 | Local private-source processing; no pilot/policy support assurance | Named offline pilot with auditable policy and trusted artifacts |
| Overall adoption readiness | 3 | Working prototype, no release or recurring-user evidence, confirmed correctness gaps | Close preview gates and observe successful meaningful repeat use |

## Architecture, positioning and adoption recommendations

Extend evidence/coverage and simple parsers already present; do not replace the scanner with a framework. Separate detection from policy and rendering, version schemas/fingerprint semantics, and add explicit limits/cancellation to graph builders. Preserve local-only defaults and explicit network features. Native AST/dataflow work must be incremental, with unresolved states; third-party adapters stay optional. Defer OCI and enterprise dashboards until pilot evidence supports them.

The strongest initial segment hypothesis is AI-assisted individual developers inspecting npm repositories before installation. This aligns with existing hooks and a direct approval decision. Local/offline operation is valuable but not unique; competitors offer deeper specialized analysis. The differentiator to validate is explainable installation-path evidence in a minimal pre-execution workflow. Primary adoption barriers are source-only installation, unmeasured false positives, uncertain coverage and lack of stable integration policies.

## Comprehensive planning report index

1. Executive summary, repository/maturity assessment and verified gaps: this document and [capability matrix](CAPABILITY_MATRIX.md).
2. Target users and positioning: [Product strategy](PRODUCT_STRATEGY.md).
3. Competitive opportunities and build/integrate/defer choices: [Competitive analysis](COMPETITIVE_ANALYSIS.md).
4. Adoption barriers, onboarding and documentation: [Developer experience](DEVELOPER_EXPERIENCE.md).
5. Architectural direction: this report, Product strategy and authoritative [technical roadmap](ROADMAP.md).
6. Installation, distribution and version gates: [Release strategy](RELEASE_STRATEGY.md).
7. AI/approval integration: [Agent strategy](AI_AGENT_INTEGRATION.md).
8. GitHub and other CI: [Integration strategy](INTEGRATION_STRATEGY.md).
9. Prioritized releases, top ten and first 30 days: [Adoption roadmap](PRODUCT_ADOPTION_ROADMAP.md).
10. Security validation and accuracy: [Benchmark strategy](BENCHMARK_STRATEGY.md).
11. Community/launch drafts: [Community strategy](COMMUNITY_STRATEGY.md).
12. Success metrics: [Adoption metrics](ADOPTION_METRICS.md).
13. Engineering requirements and issue drafts: [Prioritized backlog](PRIORITIZED_BACKLOG.md), [JSON](backlog.json), [issue drafts](ISSUE_DRAFTS.md).
14. Enterprise and business-model options: [Enterprise readiness](ENTERPRISE_READINESS.md).

Together these files are the comprehensive final planning report; requirements are linked rather than copied across documents.

## Assumptions, trade-offs and unresolved decisions

Capacity, budget, actual users, install conversion and accuracy are unknown. Dates are conditional planning windows. Assume one small maintainer team, preserve Apache-2.0, and prioritize npm. Confirm owners, native ARM runner availability, disclosure channel, signing trust identity and preview severity policy before implementation. Accuracy work trades feature breadth for trust; optional adapters trade maintenance burden for coverage. A skill cannot enforce every command; snapshot-to-execution races remain a host integration problem. External product documentation can change and must be pinned/retested. No production-ready or comparative superiority claim is supported.

Recommended review decision: approve the beachhead and narrowly scoped P01–P10 preview plan, resolve owners/capacity, then authorize selected implementation tasks. Stage 4 is intentionally pending the user's roadmap approval, as requested.
