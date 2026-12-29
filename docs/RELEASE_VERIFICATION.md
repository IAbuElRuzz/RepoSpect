# Verify RepoSpect release artifacts

Status, 2026-12-09: the release pipeline is configured for signed build provenance, release SBOMs and repeat-build checks. Hosted validation at 39ce9ce: [all six test/package jobs passed](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48270032950). The package jobs exercised pinned Syft installation, six-target archives/SBOMs, native CLI smoke, offline SBOM schema checks and two cold-cache native binary builds on Linux amd64, macOS arm64 and Windows amd64. This is separate from the still-unexecuted tag-only signing workflow. No tagged release or real RepoSpect signing run has been exercised yet. Do not describe the project as shipping authenticated releases until the end-to-end gates pass. This guide describes that configured contract and the remaining acceptance checks.

## Publisher policy

Use an independently installed, trusted GitHub CLI with `gh attestation verify` and the flags below. The helper has been checked against CLI 2.106.1; other versions require compatibility validation. Python 3.10+ is needed only for the optional verifier script. Neither tool is required for ordinary RepoSpect scanning.

Expected identity:

| Property | Required value |
| --- | --- |
| Repository | `IAbuElRuzz/RepoSpect` |
| Immutable repository ID | `1449408104` (GitHub API reviewed 2026-12-09) |
| Signer workflow | `IAbuElRuzz/RepoSpect/.github/workflows/release.yml` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Certificate identity | `https://github.com/IAbuElRuzz/RepoSpect/.github/workflows/release.yml@refs/tags/<reviewed-tag>` |
| Source and signer digest | Exact reviewed 40-character commit SHA |
| Source ref | `refs/tags/<reviewed-tag>` |
| Predicate | `https://slsa.dev/provenance/v1` |
| Runner | GitHub-hosted; reject self-hosted signatures under this policy |

The repository ID guards against reuse of a renamed repository's old name. The expected tag, commit, identity, verifier and roots must come from your own review/trust process; do not take them solely from the unverified artifact. A verified signature establishes this build's origin and byte identity, not software safety or the accuracy of detections. Compromise of the trusted repository, workflow, compiler or runner remains in the trust model.

## Online verification before extraction

From a trusted checkout of RepoSpect, select an actual published asset and reviewed tag/commit:

```sh
python3 scripts/verify_release.py /downloads/repospect_VERSION_linux_amd64.tar.gz \
  --tag vMAJOR.MINOR.PATCH --commit FULL_REVIEWED_COMMIT_SHA
```

The placeholders intentionally do not name a nonexistent release. The helper calls GitHub CLI without a shell, requires successful signature/digest/issuer/workflow/ref/commit verification and checks the immutable repository ID in the verified certificate. Failure, malformed results, an empty result or missing identity fails closed. It never extracts or executes the artifact. GitHub CLI may need network access/authentication for online attestation retrieval; this is separate from RepoSpect's offline scanner.

Verify the archive you intend to extract, its `.cdx.json` SBOM, `checksums.txt` and `reproducibility.json` individually with the same policy. Then compare the archive SHA-256 with its manifest entry, following [installation](INSTALLATION.md). Checksums alone are insufficient to authenticate a publisher.

## Offline verification

On a trusted connected machine, provision GitHub CLI and retrieve current trust material through its authenticated trust-root mechanism:

```sh
gh attestation trusted-root > trusted-root.jsonl
```

Transfer the independently provisioned verifier, reviewed policy/tag/commit, trust-root file, artifact and `provenance.sigstore.json` release bundle into the offline environment. The bundle is untrusted until signature verification succeeds. Do not trust a replacement root supplied by the same unverified download. Run:

```sh
python3 scripts/verify_release.py /downloads/repospect_VERSION_linux_amd64.tar.gz \
  --tag vMAJOR.MINOR.PATCH --commit FULL_REVIEWED_COMMIT_SHA \
  --bundle provenance.sigstore.json --trusted-root trusted-root.jsonl
```

Both offline inputs are required together. An offline verifier cannot discover later trust-root revocations, repository renames or newly rotated keys. Record the trusted-root retrieval date and refresh through your approved transfer process. The helper checks the stable repository ID in addition to the name. A network-isolated test of a real RepoSpect bundle remains required before an air-gapped-support claim. See GitHub's [offline verification guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline) and [verification policy flags](https://cli.github.com/manual/gh_attestation_verify).

## What the release files establish

- **Archive:** packaged binary, documentation, inert demo, schema/license material and maintainer helpers. Source code is not an executable installation prerequisite.
- **`.cdx.json`:** per-archive CycloneDX 1.5 inventory produced by pinned Syft. The selected Go binary cataloger identifies compiled modules/stdlib; file components record every bundled file and SHA-256. Test-only dependencies in bundled `go.mod` are not presented as linked runtime dependencies. The inventory is schema-validated and its file digests are compared with actual archive bytes. It is not a vulnerability assessment or a complete license/legal analysis. Upstream license notices remain in the archive.
- **`reproducibility.json`:** compares every release binary with two cold-cache builds from `git archive HEAD`, in separate source directories on the same host/compiler. Each build starts with empty build and module caches and no network: pinned dependencies are read from the host's Go download cache and verified against `go.sum`. It records compiler, source commit, version, host and target digests. This is measured repeatability on one builder; independent operators/toolchains and byte-for-byte archive reproducibility remain unverified. Archive metadata and SBOM timestamps can vary.
- **`provenance.sigstore.json`:** signed SLSA build provenance covering the final six archives, six SBOMs, checksums and reproduction evidence. The SBOM files are signed subjects themselves; the pipeline does not claim separate SBOM predicate attestations. A cryptographic bundle is not its own trust root.

Builds use `-trimpath -buildvcs=false` and an empty build ID; release version remains injected into the CLI and reports. The signed provenance/reproduction record carries the reviewed source commit. Syft reports the main Go module version as `UNKNOWN` because the binary lacks a module version; the archive's metadata records the actual release version. Do not reinterpret `UNKNOWN` as a resolved module version.

## Maintainer gates and tool choices

GoReleaser v2.8.2 remains the archive/SBOM/checksum builder. `scripts/install_syft.py` downloads Syft v1.57.2 only for reviewed maintainer hosts, verifies a committed SHA-256 before extraction and extracts the known binary. Pins came from [the immutable upstream release](https://github.com/anchore/syft/releases/tag/v1.57.2); they rely on reviewed GitHub/TLS origin, not independent upstream signature verification. Syft is Apache-2.0 and is a release-only tool, never a scanner runtime dependency. Its explicit configuration disables update checks, enrichment and remote/local-cache license lookup. The file/Go binary catalogers inspect our own artifacts without running them.

[actions/attest v4.2.2](https://github.com/actions/attest/tree/1e69f48acb82d1966a394da916b4c1698aa569d6) is pinned by full commit and uses GitHub OIDC/Sigstore (MIT action). It avoids a stored long-lived signing key. Public-repository attestations expose public build metadata to the transparency infrastructure; this is release engineering, not user scan telemetry. The tag-only release job has `contents: write`, `id-token: write` and `attestations: write`; PR/package jobs retain read-only access. No pull-request trigger can sign or publish. Keyless signing does not provide macOS notarization or Windows Authenticode.

The release workflow builds without publishing, checks the exact final bytes, compares six binaries, signs, verifies the bundle against the strict policy, and runs real negative cases (changed bytes, wrong issuer, wrong workflow and wrong commit). Only then does GitHub CLI create a **draft** with those exact assets. This replaces GoReleaser's direct upload step because its pinned OSS version cannot resume publication after an external attestation/verification step. Archive configuration and draft intent are preserved. Automated notes are reviewed before public release; reruns fail on an existing draft rather than replacing assets silently.

Local unit tests validate wrapper policy, repository-ID checks, error propagation, installer digest rejection, SBOM file coverage/digest checks and reproducibility mismatch handling. They do not prove cryptography. Real signature positive/negative checks require the authorized tagged workflow; no local mock is counted as a signed-release validation. The first release additionally needs downloaded-byte verification by a separate reviewer, network-isolated bundle verification, independent build comparison and native OS installation/upgrade trials. Creating a tag, a release or publishing its draft requires explicit authorization.
