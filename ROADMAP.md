# RepoSpect product direction

**Inspect before you execute.** Help developers and their coding agents review unfamiliar repository installation behavior locally, without executing inspected code.

This roadmap is proposed for review, based on the 2026-12-08 assessment of b592501. No public release exists yet. Following user approval to continue, the first correctness/privacy batch (RS-P01–P03) and scan-report contract batch (RS-P04) have been implemented and locally validated; see [implementation status](docs/IMPLEMENTATION_STATUS.md). RS-P05 now has locally checked six-target archives and macOS amd64 packaged smoke; hosted packaging smoke also passes on Linux amd64, macOS arm64 and Windows amd64. RS-P06 adds locally validated release inventories and repeat-build checks; real signed-release verification and user installation trials remain gates. Dates remain conditional on engineering capacity and validation.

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

[docs/ROADMAP.md](docs/ROADMAP.md) remains the authoritative technical roadmap for M1–M9. Its baseline descriptions have been reconciled with the implemented coverage/fingerprint/shell foundations; remaining work is not a claim that those foundations are absent. [Machine-readable backlog](docs/backlog.json) and [local issue drafts](docs/ISSUE_DRAFTS.md) are ready for review, not published issues.
