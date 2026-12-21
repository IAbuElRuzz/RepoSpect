# Report contracts and compatibility

This contract batch implements the scan-report portion of RS-P04. Reports are deterministic for the same immutable input, scanner build, configuration and optional advisory responses. Schemas describe structure; they cannot establish detection accuracy or safe execution.

## Versions

Current scan JSON uses `schema_version: "1.3"`, `tool_version` and `fingerprint_version: "1"`. The CLI supplies the same tool version printed by `repospect version` to JSON, SARIF and CycloneDX metadata, including release ldflag overrides. Direct engine callers receive the development version unless the caller supplies its actual build version before rendering. The development version still does not resolve `go install` build metadata automatically; that remains distribution work.

The 1.3 schema is an additive change from 1.2: `surfaces_considered` lists the auto-run trigger families RepoSpect analyzes, and `surfaces_unsupported` lists files of auto-run tools it found but does not analyze (each with `file`, `surface` and `description`). Any unsupported entry marks the `surfaces` module partial, so `complete` is scoped to the considered families. The 1.2 schema added tool/fingerprint version fields to 1.1. Strict 1.1 validators reject newer reports, so consumers should select the matching schema and reject unknown versions explicitly. The retained [1.1 fixture](../testdata/reports/report-1.1.json) and [1.2 fixture](../testdata/reports/report-1.2.json) were captured with the preceding native binaries against the inert demo; they contain no credential values. Both historical and current schemas are validated offline in tests. No automatic baseline migration or persisted report store is implemented.

The versioned contracts here apply to `check`, `scan`, `trace`, `deps`, `install-audit`, and the focused scan commands. `diff` still has its older unversioned JSON shape; stable diff/baseline compatibility is an outstanding P13 requirement. Do not treat it as scan JSON or a stable v1 API.

## Evidence and identities

Fingerprint algorithm 1 hashes the NUL-separated rule ID, relative path and whitespace-normalized semantic input with SHA-256, retaining the first 16 bytes as lowercase hex. Lexical rules use the matching source line; generated findings use their description. This is stable across unrelated line insertion, not renames or changes to the matching line. Hashing is an identity mechanism, not a secrecy guarantee against guessing known input.

Occurrence IDs are separate and may change with line movement. Existing lexical/generated IDs retain their established producer-specific hashes; OSV IDs became opaque hashes in the preceding privacy batch. Do not parse IDs for package names, severity or source positions. Fingerprint compatibility tests compare the current inert demo with the prior 1.1 fixture. Future semantic changes require an explicit fingerprint-version decision and migration guidance, not silent reclassification of old baselines.

Source lines are one-based; lexical columns are one-based byte offsets with an exclusive end. Generated manifest positions remain approximate and may have one-column ranges. SARIF currently exports startLine only, avoiding a false assertion that byte offsets are SARIF character columns. Graph `confirmed` means supported static syntax, `inferred` means a reference hypothesis and `unknown` means an unresolved target. None proves runtime execution.

## Coverage and policy

`complete` means coverage within implemented analysis, never that a repository is safe. Module statuses are completed, partial, skipped, unsupported or failed. Required partial/unsupported/failed modules reduce aggregate coverage. A disabled optional OSV module is skipped. Input units differ by module: trace counts manifests and shell bodies; discovery counts traversal entries, while analyzed counts files. Counts are not general detection recall. Issue details are capped at 64; issue_count preserves the total.

Policy and coverage must both be inspected. A severity threshold can yield exit 1 despite partial coverage; operational errors yield 2. Suppressions are explicit reviewed rule-level decisions, not clean evidence. SARIF includes coverage, limitations and suppression records in run properties; `executionSuccessful` follows implemented completeness as before. Suppression records are not presented as standardized per-result SARIF suppressions because suppressed findings are not retained.

## SARIF and CycloneDX

SARIF 2.1.0 is tested against the pinned OASIS schema. INFO/LOW map to note, MEDIUM to warning, HIGH/CRITICAL to error. Partial fingerprints use `repospect/v1`. Paths are URI-escaped after output redaction; a redacted path may intentionally be non-navigable.

CycloneDX 1.5 is an **inventory export**, not evidence of installed packages. Repeated ecosystem/name/version-expression tuples are deduplicated and receive deterministic opaque `bom-ref` identities computed before redaction. Ecosystem and version expression are namespaced properties. The standard component `version` field is omitted because the present model does not distinguish resolution provenance; ranges and literal pins are both retained as `repospect:version-expression` with `repospect:resolution=not-established`. Consumers of the previous export's component version must switch to this property until resolved-inventory support lands.

Metadata includes the scanner version, actual completeness, modules and limitations, and describes npm manifests/locks, pinned Python requirements and Go require declarations. Dependency relationships and package URLs are omitted rather than invented. M3/P19 owns resolved/transitive relationships. A duplicate inventory regression prevents invalid uniqueItems output.

## Validation and privacy

`go test ./...` validates empty, benign, partial, failed, hostile-metadata and duplicate-inventory reports, plus negative contract examples. Vendored schemas and the pinned test-only validator make validation offline after the Go dependency has been provisioned. Neither source code nor reports are sent to a validator service. Production scanning imports no schema validator.

All report renderers propagate write failures, including short writes, and reject missing/invalid finding evidence ranges instead of panicking. All formats apply pattern-based metadata redaction to an independent copy. Raw in-process models still retain original metadata. Redaction is limited to supported patterns; see [limitations](LIMITATIONS.md).

No release/native-platform certification or general accuracy claim follows from schema conformance. Compatibility remains pre-v1; changes must be recorded in the changelog with explicit scope and tests.
