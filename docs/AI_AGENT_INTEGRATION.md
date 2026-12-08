# AI coding agent integration strategy

No agent integration or MCP server is currently implemented. Start with an explicit CLI workflow, then a trusted user-installed skill, then tested host hooks. A skill is guidance, not an enforcement boundary. RepoSpect never grants permission to run a command and cannot replace host sandboxing or approvals.

## Current mechanisms researched on 2026-12-08

| Host | Official evidence | Proposed use and qualification |
| --- | --- | --- |
| Claude Code | [Hooks reference](https://code.claude.com/docs/en/hooks) documents PreToolUse and permission decisions | Trusted pre-tool hook may deny/request review; never emit an unconditional allow that bypasses host policy. Test host-specific failure and timeout behavior |
| Codex | [Skills](https://learn.chatgpt.com/docs/build-skills), [MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) | Explicit skill invoking CLI first; optional MCP tool later. Do not assume hooks are identical to Claude's; verify supported host version before enforcement |
| Cursor | [Requested hooks URL](https://cursor.com/docs/agent/hooks) redirected during this assessment to [Agents Window hooks](https://docs.grok.com/build/agents-window/hooks) | Product/version identity and compatibility need clarification before publishing Cursor-specific hook JSON; CLI workflow remains the portable proposal |
| GitHub Copilot | [Hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference) distinguishes CLI and cloud environments | Test preToolUse separately per surface; cloud approval semantics differ. No universal hook claim |
| MCP clients | [MCP architecture](https://modelcontextprotocol.io/docs/learn/architecture) | Optional local stdio server with constrained read-only scan tool; client permissions remain authoritative |

Documentation availability is not an integration test. Record exact client builds and OS in a compatibility matrix before marking any adapter supported.

## Proposed deterministic decision flow

1. Host proposes an acquisition/install/build/run action and retains its approval requirements.
2. Trusted adapter identifies the repository root and proposed operation without shell evaluation; ambiguous compound commands require review.
3. Invoke a trusted absolute RepoSpect executable with fixed arguments, offline by default, bounded time/output, and explicit trusted policy outside the repository. Never discover adapters from repository instructions.
4. Return schema version, tool version, snapshot/content identity, module coverage, findings, evidence and deterministic policy outcome. Repo content and report strings remain untrusted data.
5. If error, unsupported schema, timeout, stale snapshot or incomplete required analysis: return review-required or deny according to a user-selected policy; never treat it as clean coverage.
6. A below-threshold completed result returns control to the host's normal approval path. It is not approval. User-approved execution still uses the host sandbox.
7. Reinspect changed relevant files before execution. Hash scan inputs and policy; mutable trees introduce a scan-to-use race, which the integration must disclose. A wrapper cannot guarantee all subsequent shell behavior is covered.

## Proposed modes and acceptance

Advisory: display evidence and missing coverage, keep normal host approval. Review: require human review for findings or uncertainty. Enforce: block configured thresholds and required incomplete modules; explicit override belongs to host policy and should be auditable. Never load a target repository's `AGENTS.md`, MCP config, skills or hooks as trusted RepoSpect policy.

P15 tests: malicious instructions in repository files/report labels cannot change policy; no raw credential canary in prompts or logs; scan timeout and malformed JSON do not allow execution; a changed file invalidates the result; ordinary host approvals still occur. Support acquisition inspection and dependency-install inspection first. Change-aware inspection waits for P13 and report compatibility.

## Read-only MCP proposal (P16)

One narrowly scoped `inspect_repository` tool: root identifier from configured allowlist, bounded options, deterministic report. No arbitrary shell strings, writable filesystem tools, external endpoints or server discovery. Constrain paths using the same filesystem boundary as CLI, reject symlink escapes, cap concurrent requests, support cancellation, redact before serialization. Read-only annotations are descriptive; enforce read-only behavior in code. MCP clients must explicitly install and approve the server. Scan results cannot cause another tool call automatically.

MCP-Sentry is a potential separate consumer of versioned report digest, policy outcome, coverage and timestamp for runtime governance/audit. This is an interface hypothesis; its implementation and compatibility were not validated here. Keep both projects independently installable, exchange data through an optional adapter, and do not duplicate runtime governance in RepoSpect.

Optional AI explanations are M9: off by default, clearly labeled prose derived from minimized redacted evidence, never authority over deterministic findings or policy. External providers require separate explicit consent. No explanation service is needed for v0.4.
