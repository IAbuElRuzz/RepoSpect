# Community and launch strategy

No launch publication or outreach is authorized by this planning task. Drafts below use present capabilities and must be refreshed against an actual released version before posting.

## 30 / 60 / 90 days

- Days 1–30: close preview gates, recruit volunteer installers from existing developer/security contacts, establish monitored private disclosure and feedback templates. Prepare one reproducible demo and documentation. Seek a few npm maintainers, AI-assisted developers and one security reviewer; do not scrape or contact named individuals automatically.
- Days 31–60: publish an evidence-based technical demo after release approval; invite workflow pilots and triage their failures. Test GitHub, Go and security communities with tailored examples. Use Dev.to/LinkedIn for an installation walkthrough; request community feedback without promotion spam.
- Days 61–90: share measured lessons and limitations, demonstrate safe CI reporting and agent review, invite contributors to specific validated gaps. Consider Show HN/relevant Reddit communities only when installable artifacts and a maintainer response window exist. Newsletters, OSS directories, DevSecOps meetups and conferences follow a repeatable demonstration, not speculative launch claims.

## Announcement draft

“RepoSpect helps you inspect unfamiliar repositories before running their installation scripts. It scans locally, reports static indicators and follows supported installation references without executing inspected code. The preview includes npm lifecycle inspection, bounded Trace graphs, dependency inventory and JSON/SARIF reports. Coverage is limited: lexical matches can include benign comments and strings, and no findings does not mean safe. We are looking for developers willing to try installation and tell us whether the evidence improves a real review decision.”

Add a verified release link and actual installation instructions only after publication.

Concise description: “A local-first Go CLI for reviewing unfamiliar repository installation behavior and evidence-backed static execution references before you run code.”

## Demonstration article drafts

**Article 1: Reviewing an npm hook without running it.** Start with the problem of unfamiliar `preinstall` scripts. Show the real included fixture command from DEVELOPER_EXPERIENCE.md and its 3 files/7 findings. Explain manifest definition, parsed invocation and inferred string reference separately. Walk through RS200's co-occurrence evidence and why it is not proof of credential theft. End with a manual review checklist and supported-coverage link. Capture actual output; no manufactured attack video.

**Article 2: Introducing repository inspection into CI without alert fatigue.** Show an inert baseline and a changed hook, preserve error/partial states, and use reporting mode before enforcement. Explain least privilege, trusted policy and why untrusted PR scripts are never executed. This article is blocked on P13/P14 and must not present them as available today.

Use cases: reviewing a newly cloned npm project; inspecting an agent-proposed installation; investigating a changed CI permission; generating local evidence for a security review. Each example must show its uncertainty and manual next step.

## Contributor onboarding and good first issues

Read CONTRIBUTING.md and threat model; build RepoSpect; inspect the inert demo; select one issue with acceptance criteria; add a benign counterexample and focused regression test; run gofmt, tests/race/vet; update coverage limits. Never run suspicious fixture commands or include real credentials. Suggested first issues after maintainer scoping: correct SBOM coverage description (part of P04), update command-reference documentation (P09), add benign lifecycle fixtures (P10), improve error/help assertions (P07). Parser semantics, credential redaction and archive confinement need experienced review rather than a good-first-issue label.

## Feedback, triage and disclosure

Use existing bug/feature templates for public nonsensitive feedback. Add install/comprehension fields and a clear false-positive label. Proposed labels: area:trace, area:coverage, area:release, area:dx, area:integration, area:security, kind:bug, kind:docs, kind:research, priority:P0–P3, good first issue. These are drafts, not remotely created labels.

Weekly triage: reproduce inert case; classify supported/unsupported/bug; link duplicate; assign priority and owner; ask for missing non-sensitive evidence; close with explanation. Proposed response target: five business days for ordinary reports, capacity-dependent, not a security SLA. Establish a monitored private channel and backup maintainer before inviting sensitive reports; SECURITY.md currently says none is established. Sensitive reports must never be redirected to a public issue. Maintainer approval is needed to configure a channel or make service commitments.

Release communication should include verified artifact links, migration notes, changed coverage, measured regressions, known limitations and acknowledgements with consent. Do not manufacture stars, endorsements, downloads or user testimonials.
