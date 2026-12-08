# Changelog

## Unreleased

### Correctness and privacy fixes

- Redact supported credential patterns from report metadata and CLI errors across all report formats and revision output; preserve original analysis and graph identity. Withhold matching metadata from opt-in OSV requests and use opaque OSV finding IDs.
- Report malformed manifests, Go replacement/parser limitations and graph budgets in affected module coverage; include unchecked versions in OSV input counts.
- Mark unsupported shell options/control flow/directory changes unresolved instead of claiming complete tracing; add parser, output-redaction and coverage regressions plus a parser fuzz target.

Some scans now correctly return incomplete coverage (exit 3). OSV finding ID representation changed; see docs/IMPLEMENTATION_STATUS.md for compatibility and validation details.

Initial implementation: bounded local scanning, deterministic behavioral rules, evidence-backed static reference graphs, dependency inventory, opt-in OSV lookup, anonymous GitHub snapshot acquisition, committed-revision comparison and report exports.

Public project preparation adds README artwork, contribution templates and release guidance. No versioned release has been published or validated yet. The full production feature scope remains under development; see docs/ROADMAP.md.
