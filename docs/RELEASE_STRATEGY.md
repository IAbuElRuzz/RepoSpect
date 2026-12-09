# Release strategy and distribution gates

No GitHub releases existed at assessment time. Keep the proposed v0.1→v1.0 sequence because development has not established a public stable release contract. Each version must provide a useful tested outcome; do not publish version placeholders. [Product adoption roadmap](PRODUCT_ADOPTION_ROADMAP.md) maps milestones to provisional time windows.

## Existing configuration assessment

`.goreleaser.yaml` retains configuration version 2, CGO disabled, Linux/macOS/Windows × amd64/arm64, tar.gz with Windows ZIP override, trimpath/build-id removal/version ldflag, checksums and draft releases. GoReleaser v2.8.2 was downloaded from its official release and checked against its published SHA-256 before use. `goreleaser check` and a six-target snapshot passed locally on 2026-12-08. That digest check establishes consistency with the downloaded manifest, not independent publisher authentication.

Actual inspection showed that the original `docs/*` already included nested assets, but archives lacked the demo, schemas/licenses, changelog, contribution guide and root roadmap. The archive list now includes these plus the smoke helper, module metadata and retained legacy report fixture. The helper validates checksums and packaged Markdown/HTML file links; four regressions cover tampering, traversal/path rejection and broken links. Native macOS amd64 checks passed for the inert demo, version agreement, existing explicit configuration and exits 0/1/2/3, using a temporary path with spaces and Unicode. All six archives passed contents/digest/link checks. [Installation and target evidence](INSTALLATION.md) records the remaining native and user-installation gaps.

The reusable three-OS package workflow gates the tag-driven release job. Packaging at c8511bb passed on Linux amd64, macOS arm64 and Windows amd64 ([run 48156031027](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48156031027)); that run failed a separate Windows schema-digest test because Git converted a vendored license to CRLF. Commit 342592d preserves upstream bytes. Other native ARM combinations and real download/install trials remain unverified.

RS-P06 now adds digest-pinned Syft v1.57.2 release SBOMs, offline schema/file-digest checks and two cold-cache builds from committed source. All six local binary comparisons passed on one host; this is not independent-builder or archive reproducibility. Build metadata uses `-buildvcs=false`; the release version stays injected, and provenance records source identity. Hosted validation at 39ce9ce: [all six test/package jobs passed](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48270032950). The package jobs exercised pinned Syft installation, six-target archives/SBOMs, native CLI smoke, offline SBOM schema checks and two cold-cache native binary builds on Linux amd64, macOS arm64 and Windows amd64. This is separate from the still-unexecuted tag-only signing workflow.

The tag-only pipeline builds without uploading, verifies final bytes, signs provenance with the pinned actions/attest v4.2.2 commit, checks the strict publisher policy and negative cases, then creates a draft using GitHub CLI. The existing GoReleaser configuration and draft intent remain; its direct upload is skipped so external signature checks run before draft creation. No tag or release was created here. Signing permissions are restricted to the release job, never PR/package jobs. See [RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md) for identity, roots, licensing, tool pins, offline use and trust limitations.

The first real signing run, offline bundle test, independent reviewer/builders, native installation matrix and OS code signing remain open. Local configuration and mocked wrapper tests are not evidence of successful cryptographic verification. Do not waive these gates or claim production readiness.

Hosted follow-up: all six test/package jobs passed after the byte-preservation fix at 342592d ([run 48252688812](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48252688812)). This validates P04/P05 on that commit; P06 adds new steps and needs separate CI evidence.

## Channels and order

| Channel | Priority / decision | Required evidence |
| --- | --- | --- |
| GitHub release archives | P0 primary | Native install/version/demo, SHA-256, authenticated origin, links and contents |
| `go install` | P1 secondary | Version-pinned module path; meaningful build metadata rather than constant dev version; minimum supported Go |
| Homebrew | P1 after release pilot | Maintained formula/tap, checksum, install/upgrade/uninstall tests; do not claim a formula exists |
| Windows | P1 evaluate winget first, Scoop alternative | Manifest ownership, architecture and signature/installer behavior tested |
| Linux packages | P2 | Start with archives; add deb/rpm only with maintainer and demand |
| Docker | P2 optional isolated scanner | Non-root, read-only target mount, no Docker socket, no network by default, digest pin, temporary output mount; not execution sandbox for target code |
| Reproducible builds | P1 release trust | Two independent clean builds with fixed toolchain/inputs; explain binary versus archive differences |

Primary instructions must not pipe a downloaded script into a shell. Offline runtime is distinct from downloading tools or verification material. Supply offline verification material and document trust roots.

## Version gates

| Version | Independently useful scope | Gate |
| --- | --- | --- |
| v0.1 public preview | Installable bounded inspection with honest limits | P01–P09 critical acceptance, basic corpus smoke, monitored disclosure, tested artifacts |
| v0.2 trusted inspection | Validated evidence/coverage and measured quality | P10–P12; no unmeasured accuracy claim; scoped Trace improvements |
| v0.3 developer workflows | Reporting-only Action and reviewed baselines | P13/P14 least privilege, policy audit, schema compatibility |
| v0.4 AI-assisted development | Explicit pre-execution review integration | P15 and, only if demanded, P16; host approvals preserved |
| v0.5–v0.9 | Selected parser/dataflow/ecosystem improvements | Each advertised capability independently benchmarked and documented |
| v1.0 | Stable contracts and validated deployments | P25 independent review, no unresolved release-blocking issues, migration/retention/support policies and real pilot evidence |

## Release checklist

- [ ] Reviewed commit, clean controlled build environment, current Go security review and pinned build tooling.
- [ ] Unit/integration/race/vet checks pass; adversarial fixtures and advertised-format schema tests pass; no inspected commands execute.
- [ ] `goreleaser check` and draft/snapshot build pass using the pinned tool; inspect actual archive file lists and licenses.
- [ ] Linux amd64 and arm64: native version, inert scan, incomplete scan, Unicode/path, cancellation and install/upgrade checks.
- [ ] macOS amd64 and arm64: same native checks, plus quarantine/signing expectations documented.
- [ ] Windows amd64 and arm64 where supported: same checks, reserved paths, ZIP extraction, PowerShell and version behavior. Mark unsupported or experimental targets explicitly if native runners are unavailable.
- [ ] All six cross-builds pass; record that these are additional build checks, not replacements for native tests.
- [ ] SHA-256 for each archive verifies; tampered archive fails verification.
- [ ] Signature/attestation verification checks trusted issuer and repository/workflow identity, subject digest and commit; wrong identity fails. Store offline verification bundle where supported.
- [ ] Release SBOM describes RepoSpect and bundled materials, separate from a report of inspected dependencies.
- [ ] Independent reproducibility comparison recorded; any variance explained, no unsupported reproducibility badge.
- [ ] Upgrade from previous preview retains supported flags/contracts or includes documented migration. For first release mark upgrade-from-release N/A and test dev-to-release configuration behavior.
- [ ] CLI/JSON/SARIF versions agree; suppressions/baseline compatibility tested; downgrade guidance and removal instructions included.
- [ ] README install command, demo fixture, screenshots, help and release notes match assets.
- [ ] CHANGELOG includes behavior, coverage, breaking changes and security limitations; automated notes are reviewed, not blindly published.
- [ ] Security review and monitored private disclosure route confirmed by maintainer; no real secret values in artifacts.
- [ ] Human reviews the generated draft; publishing/tagging requires separate user authorization.

Use semantic versioning for software and explicit report-schema versions. During 0.x, announce breaking changes and provide fixtures; at v1.0 define deprecation periods and supported versions. Checksums detect corruption; signatures/provenance establish a verifiable origin under declared trust assumptions, not proof of safe behavior.
