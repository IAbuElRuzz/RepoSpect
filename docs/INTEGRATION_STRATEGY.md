# CI/CD integration strategy

Current integration is a CLI with JSON/SARIF and committed snapshot diff; there is no official Action, baseline engine or PR bot. `diff` has text/JSON output and no fail-on policy. Do not advertise planned flags or an unpublished `uses: IAbuElRuzz/RepoSpect@v1` action.

## Official Action design (P14, after P04/P06/P13)

Prefer a thin wrapper around verified precompiled binaries, pinned by full Action commit and immutable binary version/digest. Inputs: target path, report/enforce mode (default report), severity, incomplete-coverage policy (default report), trusted explicit policy path, optional reviewed base revision, timeout. Outputs: result state, finding counts, coverage state, report path, tool version and resolved snapshot identity. No `install`, build, project scripts, local actions or MCP server execution inside the inspected tree.

For pull requests use `pull_request`, read-only contents permission, no secrets and no credential persistence. Fetch only required base/head objects. Never combine untrusted checkout with `pull_request_target` and write credentials. Pin checkout/upload actions. Reports are untrusted data: constrain paths, escape summary Markdown/HTML and cap output. Upload SARIF only where permissions and repository settings support it; fork restrictions must fall back to downloadable artifacts and step summaries. Grant `security-events: write` only to an appropriate upload job; do not broaden scan permissions. Default-branch jobs can establish a reviewed baseline artifact, bound to commit, policy hash, schema and scanner version.

Report mode must preserve findings and partial/error states in outputs and summary. It may keep an adoption job non-blocking but must never rename error/partial as success. Enforcement blocks thresholds and handles partial coverage through an explicit independent setting. Exit 1 can coexist with partial coverage: inspect JSON, not only exit code. Baselines cannot suppress operational failures. Suppressions need rule/path or fingerprint scope, reason, owner, expiry and provenance. Do not trust a baseline or policy changed by the PR being scanned.

Use a step summary first; defer comments. If authorized later, maintain one identified comment updated per PR/head, cap findings and avoid posting unchanged results. No comment publishing is authorized by this planning task.

## Minimal current CLI recipe

With a trusted RepoSpect binary already installed, run in a low-privilege workspace (save outputs outside the inspected root):

```sh
repospect scan . --offline --format sarif --fail-on high > /tmp/repospect.sarif
```

This is enforcement, not a complete workflow or safe default for every project: exit 3 is common when excluded directories exist. For initial reporting, capture the code explicitly, retain the artifact, and label 0 completed, 1 threshold, 2 error, 3 partial. Never append `|| true` without recording the original result. A future wrapper should produce JSON and SARIF from the same immutable scan result rather than scan a mutable checkout twice.

## Integration priorities

| Platform | Plan | Acceptance |
| --- | --- | --- |
| GitHub | First official wrapper; PR and default-branch jobs | Fork PR, no secrets, invalid report, timeout, malformed baseline and partial scan fixtures pass |
| GitLab CI | CLI recipe after GitHub pilot | Read-only runner, preserved reports and original code; no implied native security dashboard support |
| Jenkins | Trusted binary and pipeline recipe | Agent workspaces isolated; credential bindings absent during inspection |
| Azure DevOps | CLI/artifact recipe | Explicit failure policy and bounded logs; no service connection needed for local scan |
| pre-commit | Optional local hook later | Explain scan cost and that commit-time inspection is not pre-install protection |
| Other platforms | Defer until a named pilot | Require a documented repeatable workflow before building a maintained adapter |

Acceptance includes testing on an inert PR whose package hooks would create a sentinel if executed; the sentinel must stay absent. Review the [GitHub secure-use guidance](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions) before implementing the wrapper. Runtime validation and permission review are release gates, not claims made by these examples.
