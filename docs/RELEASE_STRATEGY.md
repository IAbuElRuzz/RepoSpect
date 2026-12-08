# Release strategy and distribution gates

No GitHub releases existed at assessment time. Keep the proposed v0.1→v1.0 sequence because development has not established a public stable release contract. Each version must provide a useful tested outcome; do not publish version placeholders. [Product adoption roadmap](PRODUCT_ADOPTION_ROADMAP.md) maps milestones to provisional time windows.

## Existing configuration assessment

`.goreleaser.yaml` uses configuration version 2, CGO disabled, Linux/macOS/Windows × amd64/arm64, tar.gz with Windows ZIP override, trimpath/build-id removal/version ldflag, checksums and draft releases. Preserve it and validate rather than replace it. The release workflow pins GoReleaser v2.8.2, uses a tag trigger and contents-write only in the release job, and runs tests before publishing a draft. It does not configure signing, provenance, release SBOMs or native six-target installation checks. `docs/*` does not explicitly include nested assets or the demo fixture, so packaged README/demo links need archive inspection. SARIF hardcodes tool version 0.1.0, unlike CLI ldflags.

Static review completed; the GoReleaser executable was not installed, so `goreleaser check` and snapshot packaging were **not run**. No release configuration was modified. Do not infer reproducibility from flags or runtime support from cross-compilation. Validate the existing pinned version first; a later upgrade is a separate reviewed change. See [GoReleaser Go build configuration](https://goreleaser.com/customization/builds/builders/go/).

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
