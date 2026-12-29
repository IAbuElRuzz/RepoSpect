# RepoSpect product direction

**Inspect before you execute.** Help developers and their coding agents review unfamiliar repository installation behavior locally, without executing inspected code.

This roadmap is proposed for review. It is based on the 2026-12-08 assessment of b592501 and was last updated on 2026-12-29 against `main` at 1cac099. No public release exists yet, and no milestone below is complete. Dates remain conditional on engineering capacity and validation.

Status of the v0.1 work; see [implementation status](docs/IMPLEMENTATION_STATUS.md) for the evidence:

- **On `main`, first batches validated:** metadata redaction, coverage consistency and conservative shell handling (RS-P01–P03), and scan-report contracts (RS-P04). Their documented limits still apply.
- **On `main`, partial:** packaging (RS-P05), release inventories and repeat-build checks (RS-P06), command arguments and help (RS-P07), and documentation reconciliation (RS-P09). Packaging smoke passes locally on macOS amd64 and in hosted CI on Linux amd64, macOS arm64 and Windows amd64.
- **Still open for v0.1:** a real signed-release rehearsal, installation and upgrade checks, text review guidance and shell completions, first-use observations (RS-P08), a monitored disclosure channel (RS-P17), and the v0.1 subsets of the labeled corpus (RS-P10) and resource bounds (RS-P11).
- **Not on `main`:** detection of configuration that runs commands automatically, such as editor tasks and agent hooks, exists on the `feat/surface-foundation` branch. Its pull request was closed without merging on 2026-12-29, and it has no backlog item yet. See the [technical roadmap](docs/ROADMAP.md#unmerged-work).

| Milestone | User outcome | Required evidence |
| --- | --- | --- |
| v0.1 — Public preview | Verified installation and understandable first inspection | Metadata redaction, honest coverage, bounded parser claims, validated reports and release assets |
| v0.2 — Trusted inspection | Measured evidence quality and clearer explanations | Independent labeled corpus, supported Trace tests and resource budgets |
| v0.3 — Developer workflows | Review introduced findings in CI | Reviewed baselines, reporting-first Action, least-privilege validation |
| v0.4 — AI-assisted development | Evidence before approving installation | Host-tested integrations that preserve approvals and disclose incomplete scans |
| v0.5–v0.9 — Deeper intelligence | Better supported paths and ecosystems | Demand-led parser/dataflow work and per-capability measurements |
| v1.0 — Production readiness | Stable, independently reviewed workflows | Compatibility, installation/security gates and recurring pilot value |

Initial focus: AI-assisted individual developers inspecting npm repositories. OCI, additional ecosystems and enterprise services need validated demand. No findings is never a guarantee of safety; lexical indicators do not prove malicious behavior.

Start with the [assessment and complete report index](docs/REPOSITORY_ASSESSMENT.md), [capability matrix](docs/CAPABILITY_MATRIX.md), [product strategy](docs/PRODUCT_STRATEGY.md), [adoption roadmap and top ten](docs/PRODUCT_ADOPTION_ROADMAP.md), [prioritized backlog](docs/PRIORITIZED_BACKLOG.md) and [release gates](docs/RELEASE_STRATEGY.md).

[docs/ROADMAP.md](docs/ROADMAP.md) remains the authoritative technical roadmap for M1–M9. Its baseline descriptions have been reconciled with the implemented coverage, fingerprint, shell, report-contract and CLI argument foundations; remaining work is not a claim that those foundations are absent. [Machine-readable backlog](docs/backlog.json) and [local issue drafts](docs/ISSUE_DRAFTS.md) are ready for review, not published issues.
