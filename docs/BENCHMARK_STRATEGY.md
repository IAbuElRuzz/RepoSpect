# Security validation and benchmark strategy

Existing tests are developer-written regressions, not an independently labeled accuracy corpus. The three-file demo measures neither general precision nor recall. Package statement coverage and passing CI do not establish detector accuracy. Publish no accuracy percentage until a versioned corpus has been labeled and measured.

## Corpus proposal (P10)

Start with 60 project-owned inert cases as a planning hypothesis: 20 legitimate automation/network/credential-reference cases, 20 suspicious capability examples, 10 supported/unresolved cross-file paths, 10 malformed/resource/path cases. Expand each advertised language and platform independently; these counts are a design target, not existing data. Label indicators and supported static relationships, not malicious intent. Include comments/strings containing commands, benign build hooks, legitimate environment access, unsupported shell expansions, cycles, nested package workspaces and partial inventory.

Maintain manifest fields: case ID, license/provenance, content hash, ecosystem/platform, expected findings and evidence ranges, expected absent findings, expected typed edges and uncertainty, required module states, limits and reviewer IDs. Two reviewers label independently without seeing scanner output, adjudicate disagreements and record rationale. Split development and held-out cases; freeze holdout before tuning, deduplicate related templates and publish composition/limitations. Do not download or execute malware. Archive bombs are bounded synthetic metadata/fixtures with explicit harness limits.

## Metrics and denominators

| Metric | Measurement |
| --- | --- |
| Finding precision / recall | TP/(TP+FP), TP/(TP+FN), with matching rule/category/path/evidence and defined duplicates; report per class and sample counts |
| False-positive / false-negative rate | FP/(FP+TN) only for predefined negative opportunities; FN/(TP+FN); undefined denominator means unavailable |
| Finding accuracy | Correct labeled outcomes / all labeled opportunities, with class imbalance disclosed |
| Graph accuracy | Edge precision/recall, correct relationship certainty, entry-to-sensitive-path reconstruction; distinguish inferred edges from confirmed syntax |
| Coverage completeness | Expected supported inputs analyzed / expected inputs; separately verify honest status for unsupported/failed cases |
| Duration / CPU / memory | Wall time, CPU time and peak resident memory with OS/architecture/Go/commit, input size and cold/warm state; five repeats minimum for initial comparison |
| Determinism | Byte-identical normalized JSON on repeated immutable inputs; exclude only documented nondeterministic metadata |
| Regression frequency | New failures per released version and time to correction; no inference from test count |

Publish confusion counts, uncertainty intervals where statistically appropriate, exclusions and limitations beside metrics. Establish resource budgets from measured representative small/medium/large repositories; do not invent absolute latency claims. A proposed 20% regression investigation threshold becomes binding only after variance is measured. Record all timeouts as failures/partial results, never remove them from timing summaries.

## Security review and release gates

| Boundary | Required adversarial validation |
| --- | --- |
| Local reads | os.Root confinement, symlink swaps, mutating trees, nonregular files, unreadable directories, traversal budgets |
| ZIP/TAR acquisition | Traversal, duplicate/case collisions, reserved Windows paths, links/special entries, declared versus actual size, bounded expansion |
| Git snapshots | Repository config/attributes, executable resolution, submodules, links, environment, process-tree termination; no checkout |
| Parsers/graphs | Fuzz simple shell parser itself (current commandReference fuzz does not cover it), malformed JSON/TOML/YAML, depth/cycles, graph global budget, context cancellation |
| Tool adapters | Exact executable/version, opt-in, no target config/plugins, controlled environment, network constraints, child-process cleanup, malformed/oversized output |
| Network | Offline denial, redirects, timeouts, response bounds, package-only OSV disclosure and pagination failure |
| Redaction/reporting | Synthetic canaries in filenames, package names, script keys, suppression reasons, URLs, diagnostics and all six formats; HTML injection if added |
| Policy/agents | Untrusted instructions cannot override policy; stale snapshot, malformed report and unavailable scanner never become authorization |
| Release supply chain | Tamper and wrong-issuer tests, SBOM/provenance, pinned workflow review and artifact origin |

For every public release: tests, schema contracts, benign/adversarial examples for every advertised feature, explicit supported platforms, installation checks, threat-model review and unresolved-risk log. Production-ready additionally requires an independent security review and closure or documented mitigation of its blocking findings. No such review is established today.
