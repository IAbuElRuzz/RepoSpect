# Product adoption roadmap — approval draft

Calendar windows start after roadmap approval and assignment of maintainers. Capacity is unknown. A planning scenario of one engineer with roughly three focused engineering days per week, plus independent review, is illustrative only: the full backlog cannot fit in 30 or 90 days. Security blockers move the release date; they do not get waived to preserve it.

| Horizon | Useful outcome | Candidate scope | Dependencies and exit evidence |
| --- | --- | --- | --- |
| Next 7 days | Trustworthy baseline and bounded preview scope | RS-P01–P04 triage, P09 reconciliation, P10 corpus design | Review inert reproducers; assign owners; approve acceptance criteria |
| Next 30 days | v0.1 public preview, if gates pass | P01–P09, minimal P10/P11/P17 | Close privacy/coverage/parser blockers, verified release assets, first-user observations; otherwise remain unreleased |
| Next 60 days | v0.2 trusted inspection | P10–P12, scoped P18/P19 | Measured corpus, validated schemas, useful evidence and fewer ambiguous relationships |
| Next 90 days | v0.3 workflow integration; v0.4 pilot design | P13–P16, P20 evaluation | Stable reports, safe diff policy, least-privilege CI; agent runtime tests before enforcement |
| Next 6 months | v0.4 and selective v0.5–v0.9 | P18–P24 selected by feedback | Parser-backed paths before credential flow; no mandatory OCI delivery |
| Next 12 months | Candidate v1.0 readiness review | P25 plus advertised feature gates | Independent review, compatibility policy, measured quality and validated pilots; not a promised launch |

## Reconcile M1–M9 without changing dependencies

| Technical milestone | Verified maturity | Product release relationship |
| --- | --- | --- |
| M1 | Coverage records, fingerprints, evidence fields, config validation and tool runner already exist; contracts remain partial | Correctness subset gates v0.1; schema and identity validation continue in v0.2 |
| M2 | Simple shell/npm syntax exists alongside inferred lexical references; no JS/Python AST or dataflow | Correct current claims before v0.1; deepen supported grammar in v0.2 and later |
| M3 | Declaration inventory, npm locks and opt-in OSV exist | Coverage fixes early; resolved graphs and ecosystems after M1 |
| M4 | Lexical credential indicators only | Selected source-to-sink work only after M2 and redaction gates |
| M5 | Lexical infrastructure/workflow/agent rules | Semantic parsers depend on M1; cross-file correlation on M2 |
| M6 | Explicit unsupported command | Defer calendar scheduling until pilot demand; retain M1/M3 prerequisites |
| M7 | Snapshot diff exists; baseline policies and consistent help do not | CLI fixes in v0.1; reviewed baselines/Action in v0.3 |
| M8 | Local tests and hosted three-OS CI pass; no released artifacts or accuracy corpus | Gates every release for its advertised scope; v1.0 adds independent review |
| M9 | Not implemented | Optional explanations and further ecosystems after M1/M2; no required AI |

M8 does not require all future M1–M9 features for a preview: it verifies everything that preview advertises. This preserves the technical graph while allowing independently useful smaller releases.

## Ten highest-impact actions

1. **P01: redact metadata too.** A synthetic token in a filename reaches report JSON; privacy is foundational.
2. **P02: reconcile coverage.** Malformed package manifests and Go replacements produce misleading module status.
3. **P03: make unsupported shell execution explicit.** `sh -c` currently reports complete trace coverage without resolving its body.
4. **P04: validate report contracts.** JSON serialization tests alone cannot establish SARIF/CycloneDX conformance.
5. **P05: produce and verify release archives.** Source-only installation excludes developers without Go.
6. **P06: bind release assets to their origin.** Checksums alone do not authenticate a publisher.
7. **P07: fix command help and policy ergonomics.** First users must understand incomplete scans and avoid accidental enforcement.
8. **P08: test the first-use journey.** The 60-second claim needs observations, including failures.
9. **P09: reconcile existing documentation.** Planning must recognize shipped foundations and successful hosted CI.
10. **P10: establish a labeled quality baseline.** It is the prerequisite for credible accuracy improvement and launch claims.

These use qualitative impact versus effort. Reach, conversion and demand are unknown; no numeric RICE score is invented. P11–P17 support adoption but do not outrank a confirmed privacy failure.

## First 30-day execution plan (after approval)

- Week 1: maintainer accepts P01–P04 acceptance criteria; preserve reproducers as regression fixtures; assign release and disclosure owners; draft independently labeled corpus. Resolve P01/P02 first.
- Week 2: complete scoped parser honesty and schema work; review identity compatibility; refresh technical status. If effort exceeds available capacity, reduce preview scope explicitly or move the date.
- Week 3: exercise pinned GoReleaser in isolated CI, inspect all six archives, verify checksums/signatures/provenance and installation on available native runners. No automatic public release.
- Week 4: observe five voluntary first-use sessions across available operating systems, record failures and comprehension, correct the guide, then review the release gate. Publish only after separate authorization.

## Iteration log

2026-12-08: prioritized privacy/coverage over expanding scanners because inert checks reproduced metadata disclosure and inconsistent status. Recognized M1 and simple M2 implementation in the initial commit. Recognized successful hosted CI at b592501. Deferred OCI calendar commitment because no pilot demand was available. Revisit with new issues, corpus results and voluntary usage reports; record evidence, previous priority, new priority and decision owner.

Execution update: following user authorization to continue, RS-P01–P03 received a locally validated first implementation slice. See IMPLEMENTATION_STATUS.md for tests and limitations. Release gates and the baseline maturity scores are not automatically satisfied by these fixes.

Execution update — RS-P04: scan JSON/SARIF/CycloneDX contract tests, consistent tool versions and inventory metadata are locally validated. No release gate is waived; P05/P06 packaging and artifact authentication are next. See REPORT_CONTRACTS.md for compatibility changes and deferred diff/resolution work.


Execution update — RS-P05: six-platform snapshot packaging, required files, links and checksums pass locally; packaged macOS amd64 smoke and configuration checks pass. The reusable three-OS package workflow is configured but unexecuted on hosted runners. P05 remains partial; see INSTALLATION.md for the explicit native evidence matrix.

Next execution order: obtain hosted package evidence after a reviewed push, close any native failures, then implement P06 origin verification with positive/negative identity checks, release SBOM and clean-build comparison. P07 command/help/summary work, P09 source/documentation reconciliation and P17 disclosure ownership can proceed independently. Schedule P08 voluntary first-use observations only when an authenticated release candidate and the guide are ready. Neither the preview date nor the 60-second activation objective is established by local packaging success.


Execution update — 2026-12-09: pushed P04/P05; hosted packaging passed on Linux amd64, macOS arm64 and Windows amd64. Fixed the separate Windows vendor-byte conversion regression. P06 now has validated release SBOMs/file digests and six-target same-builder repeatability plus a configured strict signed-provenance workflow. The next gates are hosted validation of these new steps and a separately authorized tagged rehearsal; independent verification, offline bundle checks, remaining native trials and P07/P09 still precede release/activation claims. No numerical adoption or accuracy target has been promoted to measured status.


Hosted validation at 39ce9ce: [all six test/package jobs passed](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48270032950). The package jobs exercised pinned Syft installation, six-target archives/SBOMs, native CLI smoke, offline SBOM schema checks and two cold-cache native binary builds on Linux amd64, macOS arm64 and Windows amd64. This is separate from the still-unexecuted tag-only signing workflow. Next selected implementation slice: P07 argument/help correctness, including the reproduced dash-path target-selection failure; see DEVELOPER_EXPERIENCE.md.
