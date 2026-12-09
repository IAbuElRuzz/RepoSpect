# Installation and first inspection

RepoSpect is in early development. No public binary release was available at the 2026-12-08 assessment. The current installation path is a source build; the archive instructions below are for trusted local snapshots and future reviewed releases. Homebrew, winget and signed installers are not available. The 60-second first-result objective has not been measured with new users.

## Build from reviewed source

Install Go 1.24 or later separately, review this project's source, and run from its root:

```sh
go build -trimpath -o bin/repospect ./cmd/repospect
./bin/repospect version
./bin/repospect scan testdata/suspicious --offline
```

On Windows use `go build -trimpath -o bin/repospect.exe ./cmd/repospect` and `./bin/repospect.exe`. A plain source build reports the development version. Building RepoSpect executes its trusted compiler inputs; scanning the fixture does not execute fixture scripts. Do not run these build commands in an unfamiliar repository as a substitute for inspection.

## Use a release archive

Once a reviewed release exists, select its exact version and operating system/CPU on the [official releases page](https://github.com/IAbuElRuzz/RepoSpect/releases). Download that archive and its matching `checksums.txt`. Do not mix versions. Linux/macOS use `.tar.gz`; Windows uses `.zip`. `amd64` means x86-64; `arm64` means AArch64. Cross-build availability does not establish native support; consult the target evidence below.

Checksums detect corrupted or changed bytes. A checksum downloaded alongside an archive does not independently authenticate its publisher. The configured [signed provenance verification procedure](RELEASE_VERIFICATION.md) must pass before extraction; its first real tagged run remains a release gate. Signing is not yet a validated distribution capability. Do not use an untrusted snapshot merely because its checksum matches.

### Linux and macOS

In the download directory, set the exact downloaded filename (replace the example):

```sh
archive='repospect_VERSION_linux_amd64.tar.gz'
# Linux:
sha256sum "$archive"
# macOS instead:
shasum -a 256 "$archive"
```

Compare the complete 64-character digest with the line for this exact filename in `checksums.txt`. Stop on any mismatch. After verification, extract into a new empty directory:

```sh
mkdir repospect-install
tar -xzf "$archive" -C repospect-install
cd repospect-install
./repospect version
./repospect scan testdata/suspicious --offline
```

Unsigned macOS downloads may be blocked by platform security controls. Follow your organization's software approval process; these instructions do not disable quarantine or platform protection. Native tests of local builds do not validate downloaded-file quarantine behavior.

### Windows PowerShell

Set the exact ZIP filename and compare the full digest with its matching manifest entry before extracting:

```powershell
$archive = 'repospect_VERSION_windows_amd64.zip'
Get-FileHash -Algorithm SHA256 $archive
Get-Content checksums.txt
# Continue only when the digest and exact filename match.
Expand-Archive -LiteralPath $archive -DestinationPath repospect-install
Set-Location repospect-install
.\repospect.exe version
.\repospect.exe scan testdata/suspicious --offline
```

Use a new empty destination. Unsigned downloads may require organizational approval; no Windows signing or SmartScreen acceptance claim is made.

## Understand the first result

The included inert fixture contains **three files and seven findings** in the currently tested build, including an installation hook and credential/network indicators. It uses comments and string literals; never run its package hooks or scripts. `scan --offline` only inspects the files. A complete scan describes implemented coverage, not comprehensive language analysis or safety.

Review each finding's location, confidence, impact and remediation. `./repospect trace testdata/suspicious` shows static relationships; inferred references do not establish runtime execution or credential dataflow. To inspect your own folder, replace `testdata/suspicious` with its path. Keep `--offline` for local-only behavior. Machine reports are available with `--format json`, `sarif` or `sbom`; see [report contracts](REPORT_CONTRACTS.md) and [limitations](LIMITATIONS.md).

Exit `0` means completed within implemented coverage, `1` means a configured finding threshold was met, `2` means operational/configuration failure, and `3` means incomplete coverage. Threshold status takes precedence over incomplete coverage. The demo defaults to exit `0`; adding `--fail-on high` returns `1`. No findings never guarantees safety.

## Upgrade, remove and troubleshoot

Keep each version in its own directory. Verify the replacement archive, run `version` and the inert demo, then update your user PATH to that directory. Preserve explicitly selected policy/configuration files and compare reports before enforcing a new version. JSON schema 1.2 and inventory version-expression changes require the migrations in [report contracts](REPORT_CONTRACTS.md). No previous public release exists, so release-to-release upgrade validation is not yet possible. The smoke check exercises the existing explicit suppression configuration shape only; it is not comprehensive compatibility certification.

To remove a portable installation, remove its PATH entry and delete only the directory you created for that version. RepoSpect does not install a daemon or automatically register hooks. Keep reports/configuration that you want to retain. The smoke check installs into a temporary directory and removes it after the run; user PATH and OS package-manager uninstall behavior still need user trials.

For “command not found”, use the full binary path and verify the selected architecture. For access errors, choose a readable local target and review skipped coverage; do not broaden permissions merely to silence a finding. For malformed or unsupported input, inspect module coverage and limitations. Do not infer safety from a failure. Report reproducible failures with redacted metadata through the [contribution process](../CONTRIBUTING.md).

## Packaging validation and target evidence

Maintainers can run these commands against reviewed RepoSpect sources using GoReleaser **v2.8.2**, Go, Python 3.10+ and digest-pinned **Syft v1.57.2** on PATH (provision with `python3 scripts/install_syft.py /your/tool/directory`):

```sh
goreleaser check
python3 -B -m unittest discover -s scripts -p 'test_*.py'
goreleaser release --snapshot --skip=publish --clean
python3 -B scripts/release_smoke.py
```

The helper verifies SHA-256, all six archive contents, packaged relative Markdown links, HTML asset links and per-file release SBOM digests, then runs only the host-matching packaged RepoSpect binary in a temporary directory. It checks version metadata, the inert demo, JSON/SARIF/SBOM, exits 0/1/2/3 and existing configuration syntax. `--no-native` verifies archives only. Python, Syft and GoReleaser are maintainer validation dependencies, not runtime requirements for the CLI. This helper is for trusted RepoSpect build output, not arbitrary archive acquisition.

| Target | Snapshot evidence through 2026-12-09 | Remaining runtime evidence |
| --- | --- | --- |
| macOS amd64 | Cross-build and local native smoke | Download/quarantine, manual install/upgrade, cancellation |
| macOS arm64 | Cross-build and hosted native smoke | Download/install/upgrade and cancellation trials |
| Linux amd64 | Cross-build and hosted native smoke | Download/install/upgrade and cancellation trials |
| Linux arm64 | Cross-build only | Native runner and installation trials |
| Windows amd64 | Cross-build and hosted native smoke | PowerShell/install/upgrade, reserved-path and cancellation trials |
| Windows arm64 | Cross-build only | Native runner and installation trials |

All targets remain preview/experimental; this table records evidence, not a support promise. The reusable package workflow runs on Ubuntu, macOS and Windows and logs the actual host architecture. The packaging jobs in [run 48156031027](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48156031027) passed on Linux amd64, macOS arm64 and Windows amd64; that run had a separate Windows schema-digest test failure, fixed by preserving vendored bytes. Three-OS CI does not cover all six native combinations. The P06 SBOM and native cold-cache reproduction steps also passed on those three hosts at 39ce9ce ([run 48270032950](https://github.com/IAbuElRuzz/RepoSpect/actions/runs/48270032950)). Local snapshots may include uncommitted inputs; their commit-derived version is not proof of exact source provenance. Published candidates must be built from a reviewed clean commit.
