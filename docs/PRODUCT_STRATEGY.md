# Product strategy — proposed for review

Baseline: 2026-12-08, commit `b5925011b44cbe75ba1c4fa0fae22e3e56f3a0f5`. This is a Stage 2 proposal, not an implementation commitment. [Assessment](REPOSITORY_ASSESSMENT.md) owns verified findings; [technical roadmap](ROADMAP.md) remains authoritative for M1–M9. [Backlog](backlog.json) owns work-item requirements.

## Positioning

**RepoSpect helps developers and their coding agents review installation entry points and sensitive-operation evidence in unfamiliar repositories locally, before executing them.**

Three value propositions:

1. Inspect without installing dependencies or executing inspected code.
2. Follow explainable static relationships from installation entry points to evidence needing review.
3. Keep source local and make missing coverage visible, without an account or mandatory telemetry.

These are a product direction, not a claim of comprehensive detection. Today's lexical references and limited shell parser cannot establish runtime behavior. A result with no findings is not a safety verdict.

## Beachhead hypothesis

Start with individual AI-assisted developers evaluating unfamiliar **npm/JavaScript repositories**, initially through an explicit CLI scan. Their review occurs directly before an installation decision, npm hooks already have useful coverage, and the same developer can install and evaluate the tool without organizational procurement. Python is the next research cohort, not an equal first-release promise. Interview users before treating this segment choice as validated demand.

Security engineers are valuable evaluators; platform teams become a distribution channel after evidence contracts and non-blocking CI work reliably. Do not start with enterprise management infrastructure.

## Segment analysis

| Segment | Problem and current workflow | Alternatives | Proposed value | Barriers | Required features / integration | Expected frequency (hypothesis) | Success criterion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Individual developers | Clone, skim README/scripts, then install | Manual review, sandbox, package scanners | Bounded local first inspection | Go prerequisite, noisy lexical matches, learning exit 3 | Verified binaries, clear summary, shell completion; terminal | Each unfamiliar repo, weekly for active experimenters | Independently install and explain one useful finding in observed sessions |
| AI-assisted developers | Agent explores and proposes commands; human approves | Host sandbox/approval, manual review, Socket | Evidence before approving installation | Instructions are advisory; scan can become stale | CLI JSON first, trusted skill/hook later; bind review to snapshot | Per acquisition or changed install inputs | Repeated voluntary use before installs; no host approval bypass in integration tests |
| Security engineers | Read scripts, search patterns, reconstruct paths | Semgrep, GuardDog, YARA, Gitleaks | Portable evidence and uncertainty across files | Limited language semantics and occurrences | Stable fingerprints, evidence provenance, export; CLI/SARIF | Case-driven | Correctly reconstruct labeled paths with documented unknowns |
| DevSecOps/platform | Dependency and secret scanners in PR jobs | Trivy, OSV-Scanner, Zizmor, existing gates | Introduced execution-risk findings in one review | Alert fatigue, partial coverage, runner privileges | Baselines, policy scopes, Action; CI artifact ingest | Each PR/default-branch change | Pilot retains reporting after four weeks and triages introduced findings |
| OSS maintainers | Review contributor diffs and dependency updates | Code review, Scorecard, secret scanning | Highlight hook/permission changes without executing contributions | Setup burden, false alarms, limited time | Non-blocking summaries, suppressions with reasons; GitHub | Each relevant PR | Maintainer resolves or explicitly reviews a useful finding |
| Enterprise teams | Approval and intake of third-party code | Internal AppSec tooling, commercial SCA | Offline inspection with auditable local policy | Procurement, accuracy evidence, support and deployment verification | Signed artifacts, offline policy/baselines, report export; existing security systems | Intake plus CI | Named pilot validates offline operation and repeatable policy decisions |

## Product boundaries and architecture direction

Own execution evidence, uncertainty, graph composition, local policy and the review experience. Extend the existing pipeline with narrow parser interfaces only as a second implementation needs them. Preserve discovery confinement and pure-data inputs. Version the report and fingerprint algorithm separately; downstream consumers need migration fixtures before interfaces stabilize. Put classification, policy and presentation behind explicit boundaries so a renderer cannot silently change severity or coverage.

Keep vulnerabilities, suspicious behavior, integrity failures and configuration risks separate. Use specialized tools only through explicit, reviewed adapters; the existing runner is a foundation, not a sandbox. Build neither a generic scanner marketplace nor a required hosted service. Exclude target execution, live credential validation, automatic remediation execution and automatic agent permission grants.

## Decision checkpoints

Approve the beachhead and v0.1 scope before implementation. At 30 days assess installation observations; at 60 days assess useful findings and repeated use; at 90 days choose between deeper npm Trace and another ecosystem using actual requests. Preserve Apache-2.0. Business model and paid features require a separate decision.
