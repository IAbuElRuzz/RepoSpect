# Contributing

Keep scans deterministic, bounded, local by default, and free of untrusted execution. Add table-driven regression cases for new detections, including benign examples. Evidence must support the actual claim; never equate a static indicator with confirmed compromise. Do not add real secrets, live attack infrastructure or functional malware to fixtures.

Run gofmt, go test ./..., go test -race ./... and go vet ./... before proposing changes. Document unsupported input and any network behavior. No external scanner failure may become a clean report. Discuss changes to the threat model and privacy behavior before implementation. Contributions are under Apache-2.0.

Report contracts are checked by `go test ./...` using vendored schemas and a pinned test-only validator. Provision dependencies with `go mod download` in a trusted environment first; `GOPROXY=off go test ./...` then validates offline with the populated module cache. Test compilation may need dependency provisioning, but production scanning does not load schemas or contact a validator service. Preserve upstream schema/license notices and digest pins when updating them. See docs/REPORT_CONTRACTS.md and schemas/README.md.

For packaging changes, use the pinned GoReleaser and Python checks in [the installation guide](docs/INSTALLATION.md#packaging-validation-and-target-evidence). Keep demo scripts inert; the helper invokes only the packaged RepoSpect binary. Record actual native architecture and hosted run evidence rather than treating cross-builds as native support.

Release-trust changes must preserve the identity policy and failure behavior in [RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md). Run the Python regression suite and optional `REPOSPECT_RELEASE_SBOM_DIR=/absolute/path/to/dist go test ./internal/reporting -run TestReleaseSBOMContracts -count=1`. Pinned Syft is needed for snapshots; it is not linked into RepoSpect. Do not count wrapper mocks as signature verification or same-host builds as independent reproducibility.
