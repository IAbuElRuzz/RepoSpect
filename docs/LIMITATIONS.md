# Supported coverage and remaining work

This is an early implementation, not yet a validated production security verdict engine.

Implemented: bounded static local scans; anonymous GitHub HEAD snapshot acquisition; lexical behavior, secret, infrastructure, workflow and agent rules; npm lifecycle script graph; literal cross-file references; manifest dependency inventory; npm lockfile v2/v3 inventory; pinned requirements.txt inventory; direct Go require declarations; explicit OSV queries for exact versions; revision comparison; report exports; policy thresholds and reasoned suppression.

Not implemented: OCI image filesystem/layer analysis, Trivy/Syft/Zizmor/YARA adapters, syntax trees for languages other than JavaScript, interprocedural dataflow, resolved dependency graphs, npm lockfile v1, pnpm/Yarn/Poetry/uv lock parsing, dependency confusion and typosquatting, provenance/signature/integrity verification, generic entropy-based secrets, Azure token detection, comprehensive Terraform/Helm/Kubernetes semantic parsing, binary malware inspection, AI explanation and persistent explain-by-ID. Unsupported image/explain commands fail explicitly. No actual attack, compromise, exfiltration or malware verdict is inferred from lexical matches alone.

Text matching includes comments, tests and strings. Process, eval, decoding, network and credential references can all be legitimate. Contextual review is required. Network references are INFO severity. Rules are examples of suspicious capabilities rather than comprehensive detection. No precision, recall or performance claims have been established on an independently labeled corpus.

Excluded directories, symlinks, binaries, malformed supported manifests, unsupported lockfiles, and resource limits mark the scan incomplete. Unsupported language semantics remain documented limits even when `complete` is true. That field means input coverage within the implemented pipeline, never absence of vulnerabilities. Dependency ranges remain inventory declarations; exact OSV version matches do not prove installation. Transitive inventory is only available where npm lockfiles provide it. Conditional Python requirements are inventoried without environment evaluation.

Limits: 20,000 files; 2 MiB per file; 100 MiB total; 40 directory levels; correlation only up to 500 text files and 10,000 file-reference edges. GitHub downloads are capped at 50 MiB compressed and 100 MiB expanded. Symlinks and special archive members are rejected. Git revisions with symlinks or submodules are rejected rather than partially trusted. No external tool is executed during local scans; diff invokes the installed Git binary with controlled environment and no checkout.

Future milestones: stable diff/baseline contracts, dedicated language parsers, severity enrichment, more package ecosystems, OCI adapters, broader labeled regression fixtures, profiler-guided performance budgets, signed release provenance, and independent security review.

## JavaScript analysis

JavaScript is parsed, never run, and only when a traced npm script or shell command starts it with `node` (or a node shebang) or another analyzed file loads it. Other JavaScript still receives text rules only.

Supported: CommonJS and ES modules, literal and constant-folded specifiers, `__dirname`/`import.meta` paths, `path.join`/`resolve`/`dirname`, Node file/extension/`main`/index lookup, named function calls within and across files, immediately invoked functions, and `child_process` calls whose command, arguments and working directory are constant.

Reported as unresolved: computed specifiers or commands, options passed as variables, `eval`/`Function`/`vm`, missing local modules, native modules, TypeScript/JSX and syntax the parser rejects.

Not detected, and not always flagged: commands passed through function parameters into a wrapper are unresolved at the wrapper; calls through object methods, class instances, unknown parameters or a stored `child_process` object may be missed. Package dependencies are named but their contents are not read, and `node -e` bodies are not parsed. A confirmed edge means the syntax contains that operation. It does not prove that a branch runs. No dataflow is claimed.

Budgets: 500 files, 1 MiB per file, 16 MiB total, 20,000 edges and 2,000 nesting levels; exceeding one marks the trace partial.

The parser is a pinned goja revision (MIT). Only its parser packages are linked, not its interpreter, and source-map loading is disabled so scanned content cannot name files to read. Tests are author-labeled, not an independent accuracy measurement.

## First-batch behavior changes

A restricted shell parser supports literal script invocations and explicit npm run chains. It does not evaluate commands. Interpreter flags, pipelines/conditionals/background execution, compound grammar, unsupported quoted escapes and dynamic targets are reported partial. Directory changes stop subsequent relative-target resolution because their success cannot be established. Inferred literal references may still be displayed for unsupported bodies; they are not confirmed invocations.

Report writers redact supported GitHub/AWS credential patterns, private-key blocks, URL userinfo and credential-like key=value fields from metadata as well as descriptions. This is not comprehensive secret discovery: arbitrary values and encoded forms may remain. Redaction happens on an independent output copy; raw scanner models retain original metadata for analysis. Integrators serializing models directly must apply `Report.Redacted()` / `Finding.Redacted()` and redact diagnostics. Matching dependency metadata is withheld from OSV and recorded as incomplete coverage rather than transmitted or silently treated as checked.

Scan JSON 1.2, SARIF 2.1.0 and CycloneDX 1.5 exports now have pinned offline schema tests. This establishes structural conformance for tested cases, not full semantic correctness, accuracy, installed package resolution or downstream platform acceptance. Diff JSON remains unversioned. See REPORT_CONTRACTS.md for version migration and inventory-property changes.
