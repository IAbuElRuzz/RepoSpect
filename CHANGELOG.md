# Changelog

## Unreleased

### JavaScript path evidence

- Follow JavaScript started by traced npm or shell commands: `require`/`import`, resolvable function calls (including across files) and `child_process` launches, each with an exact source range. Callbacks are inferred, never confirmed.
- Report computed modules, commands, arguments and working directories, `eval`-style code, missing local modules, native modules, TypeScript and unsupported syntax as partial coverage. Some scans that were complete now exit 3.
- RS200 now also correlates indicators in modules the hook loads.
- Building requires Go 1.26. The CLI now includes the pinned goja JavaScript parser; see THIRD_PARTY_LICENSES.txt.

### CLI arguments and help

- Scan the requested path when it follows `--`; previously a dash-prefixed path could silently scan the current directory instead.
- Command help now exits 0 on stdout (previously 2 on stderr), including `-h`, `help COMMAND` and category commands. Top-level help lists every command and labels image/explain as not implemented.
- Accept single-dash value flags such as `-format json`; reject missing flag values. A separate value beginning with `-` now requires the `--flag=value` form.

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
