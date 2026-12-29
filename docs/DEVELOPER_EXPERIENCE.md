# Developer experience and documentation plan

## Current journey and friction

README explains purpose and caveats but its large hero and badge block push installation below the first screen. Source build requires Go 1.24+. There are no published binaries. `version` prints a fixed development value unless release ldflags replace it; `go install` alone would retain that value. Top-level help omits diff, version and unsupported commands; per-command help returns an error status through `flag.ContinueOnError`. Manual argument reordering does not implement a reliable `--` delimiter. Diff lacks scan's policy/config/offline options. Progress and completion are absent. Output is plain text, but confidence and impact are present in JSON and absent from the finding text summary. Suppression is global by rule, without expiry or scope; baseline storage is absent. Evidence: `cmd/repospect/main.go`, `internal/reporting/report.go`.

## Journey and acceptance

| Step | Proposed experience | Acceptance / measurement |
| --- | --- | --- |
| Discovery | First screen: purpose, intended developer, actual small result, install link and static-analysis caveat | Five readers can describe purpose without scrolling through architecture |
| Installation | Download a versioned archive, verify authenticity/checksum, extract and run version | Native smoke record per advertised platform; no shell-pipe installer |
| First scan | `repospect scan PATH --offline`; separately show inert fixture trace | No target code executes; record time from install page to understood finding |
| Understanding | Files/modules inspected, skipped reasons, top findings, confidence, impact and next review action | User distinguishes a reference from proven execution and complete coverage from safety |
| Remediation | Review exact evidence; manually change unsafe configuration or record justified suppression | Rescan demonstrates intended change; no automatic execution |
| Integration | Reporting-only CI first, then explicit policy | Findings and incomplete coverage visible even when the job does not block |
| Recurrence | Compare committed snapshots and, later, trusted baselines | Newly introduced evidence reviewed without repeat alert spam |
| Contribution | Minimal inert reproducer and benign counterexample | Contributor can run focused tests and explain the expected classification |

## Command and presentation decisions

| Proposal | Decision | User problem / acceptance criteria |
| --- | --- | --- |
| Diagnostic command | Defer until installation support cases justify it | Must report version/platform/config provenance without credentials or network by default |
| Interactive onboarding | Defer | Current need is a reliable copyable command; no TTY requirement in CI |
| Inert demo repository | Extend existing three-file fixture | Include it in archives, label strings/comments, maintain golden result and exit code |
| Guided first inspection | Build documentation now; product change after approval | Explain actual 3-file/7-finding result and inferred versus parsed relationships |
| Deterministic explain | P12, saved-report input | Unknown IDs/version fail clearly; no network, hidden cache or AI requirement |
| Local HTML report | P23 after user demand | Escaped values, strict CSP, no remote assets, accessible keyboard navigation |
| Interactive graph | Defer behind HTML and graph correctness | Filter evidence and uncertainty without portraying all edges as runtime calls |
| Concise summary and coverage | P07, high priority | Show scope, missing coverage, confidence and next action; no numerical safety verdict |
| Shell completion | P07 following parser consistency | Bash/zsh/PowerShell output derived from actual commands; no startup side effects |

Keep machine reports on stdout, diagnostics/progress on stderr; progress disabled when non-interactive. Preserve exit codes 0/1/2/3 with documented precedence (threshold before partial coverage in scans). Treat operational errors separately. Cancellation must reach graph work, not only discovery. Use no color as a reliable default, accessible severity text, deterministic ordering and bounded summaries.

## Proposed workflow-oriented documentation map

Retain current Markdown and GitHub rendering first. Add a lightweight GitHub Pages site only after navigation is stable and users need search; no bespoke web service. Proposed pages: Getting started; Installation; First inspection; CLI reference; Findings and suppression; Execution graphs; Supported ecosystems; Limitations; Security/privacy; GitHub Action; CI recipes; Agent integration; Troubleshooting; Configuration; Contribution guide; Architecture; Benchmark methodology; Release notes; Product roadmap. Use generated command examples and link rather than duplicate technical requirements.

First-screen README revision should lead with: “Inspect unfamiliar repositories before running their installation scripts.” Follow with the positioning sentence, verified binary installation (only after release), a compact actual text result and an explicit limitations link. Keep artwork lower on the page.

## Reproducible demonstration recipe

Build RepoSpect itself from the reviewed checkout, then run `repospect trace testdata/suspicious --offline --format json`. At the assessment baseline: exit 0, 3 files, 7 findings, 13 graph edges. The existing SVG is a selected illustration, not a screenshot. Generate future screenshots and terminal recordings from this command and include the commit, tool version, platform and command. Do not run the fixture's scripts. A demo is not an accuracy benchmark.

The 60-second target includes downloading/verifying/extracting and understanding one finding. Record cold and warm runs separately, hardware/network, prerequisites, OS, retries, assistance and failures. Five participants is an initial usability sample, not a population estimate; report medians/ranges and counts, never only successful attempts.


## P07 argument and help correctness

Status, 2026-12-29: the argument/help slice below is implemented and locally tested; the text guidance and completion work is still open. The original plan and baseline evidence follow.

Rechecked against the unchanged CLI implementation now at commit `39ce9ce` on 2026-12-09: `scan --help` and `diff --help` return 2 with help on stderr; top-level help returns 0 but omits diff/version. A controlled temporary directory containing an empty `-review` directory and one unrelated benign text file reproduces a more serious target-selection bug: `scan --offline --format json -- -review` scans the current directory and reports one file, instead of scanning the requested empty directory. No target code was executed. The manual reorder loop puts dash-prefixed positionals into the flag parser's unused remainder.

Implement the argument/help slice first, preserving flags before or after a single path and treating everything after `--` strictly as positional data. Required regression cases: empty dash-prefixed target amid unrelated files; ordinary paths with flags on either side; Unicode/spaces; exactly one target; missing flag values; unknown flags; help on scan/diff/category commands; clean JSON stdout and diagnostics on stderr. Help must return 0 without starting acquisition or scanning. Enumerate implemented commands and label image/explain as unsupported. Keep exit 0/1/2/3 and severity-over-incomplete precedence.

Then address concise text confidence/impact/review guidance and shell completions with their own acceptance tests. Do not mix baseline-policy expansion or general cancellation/resource budgets into the argument fix (P13 and P11 respectively). This is a verified next-step plan, not an implemented P07 capability; independent usability observations remain P08. Disclosure ownership is P17, while documentation reconciliation is P09.
