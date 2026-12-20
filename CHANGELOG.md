# Changelog

## Unreleased

### Signal quality and real-repository robustness

- Report every occurrence of a rule in a file (one per line, up to 25 per rule per file; the cap marks coverage incomplete). Previously only the first occurrence was reported. Repeated identical lines receive an occurrence-suffixed fingerprint; first occurrences keep their fingerprint-v1 values.
- Hide network destination references (RS006) by default; they still feed lifecycle correlation (RS200). `--all-indicators` lists them.
- RS009 flags untrusted event interpolation only inside `run:`/`script:` contexts and not for numeric fields (`.number`, `.id`); privileged triggers and `write-all` are still flagged anywhere. Passing values through `env:` is the recommended mitigation and is no longer reported.
- Remote GitHub snapshots skip links, special files, oversized members and entries beyond the file/expanded-size budget, reporting them as `acquisition_skipped` partial coverage instead of failing. The download is spooled to disk (256 MiB compressed cap) and is no longer charged to `--timeout`, which now bounds analysis only. Structurally hostile archives (traversal, absolute paths, `.git`, duplicates) still fail.
- A literal prefilter skips regex evaluation on lines that cannot match, cutting a ~100 MiB scan from 41.5 s to 9.5 s on the test host with identical output. Lines containing non-ASCII bytes always run the full regex because `(?i)` uses Unicode case folding.

The default fixture scan now reports six findings (was seven: the hidden RS006). Repositories with many URLs no longer become incomplete through the hidden rule's cap.

### Release trust foundation

- Preserve pinned upstream schema/license bytes on Windows; fix the hosted CRLF digest regression.
- Generate per-archive CycloneDX 1.5 SBOMs with digest-pinned Syft and verify every bundled file hash against the archive.
- Compare binaries with two cold-cache builds of committed source. Disable automatic VCS embedding; retain injected release version and bind source identity through provenance.
- Configure pinned GitHub OIDC provenance, strict publisher/workflow/tag/commit verification and real negative cases before draft creation. Actual signing and offline verification remain untested until an authorized tagged run; no signed-release claim.

### Release packaging

- Include the inert demo, report schemas/licenses, linked guides and validation helpers in six-platform archives; retain the existing GoReleaser version and draft-release behavior.
- Add read-only three-OS snapshot validation to CI and before draft release creation; check archive digests/links plus native packaged version, demo, configuration and exit behavior.
- Document installation, upgrades/removal and experimental native targets. Local six-target packaging and macOS amd64 smoke pass; hosted runtime, signing/provenance and first-user timing remain unverified.

### Scan report contracts

- Add scan JSON schema 1.2 with explicit tool/fingerprint versions and retain a tested 1.1 fixture; verify SARIF 2.1.0 and CycloneDX 1.5 against pinned local upstream schemas.
- Align JSON/SARIF/SBOM tool versions with the CLI release version; keep fingerprint algorithm 1 unchanged.
- Deduplicate SBOM components, add opaque identity and actual coverage metadata, and move unresolved version expressions to `repospect:version-expression` rather than claiming installed component versions.
- Propagate output failures in every format and reject invalid finding evidence. The schema validator is test-only; the CLI adds no runtime dependency.

Strict JSON and SBOM consumers should follow docs/REPORT_CONTRACTS.md migration guidance. Diff JSON remains unversioned.

### Correctness and privacy fixes

- Redact supported credential patterns from report metadata and CLI errors across all report formats and revision output; preserve original analysis and graph identity. Withhold matching metadata from opt-in OSV requests and use opaque OSV finding IDs.
- Report malformed manifests, Go replacement/parser limitations and graph budgets in affected module coverage; include unchecked versions in OSV input counts.
- Mark unsupported shell options/control flow/directory changes unresolved instead of claiming complete tracing; add parser, output-redaction and coverage regressions plus a parser fuzz target.

Some scans now correctly return incomplete coverage (exit 3). OSV finding ID representation changed; see docs/IMPLEMENTATION_STATUS.md for compatibility and validation details.

Initial implementation: bounded local scanning, deterministic behavioral rules, evidence-backed static reference graphs, dependency inventory, opt-in OSV lookup, anonymous GitHub snapshot acquisition, committed-revision comparison and report exports.

Public project preparation adds README artwork, contribution templates and release guidance. No versioned release has been published; local snapshot validation is recorded above. The full production feature scope remains under development; see docs/ROADMAP.md.
