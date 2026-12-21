# Pinned report schemas

RepoSpect report contracts are project-owned Apache-2.0 files. `report-1.1.schema.json` and `report-1.2.schema.json` describe previous scanner output; `report-1.3.schema.json` describes current scan JSON, which adds scoped auto-run surface coverage (`surfaces_considered`, `surfaces_unsupported`). Their `repospect.invalid` IDs are identifiers, not network endpoints. See [contract compatibility](../docs/REPORT_CONTRACTS.md).

The `vendor/` files retain upstream licensing; they are not relicensed by the repository's Apache-2.0 license. They are used only by tests. No schema is downloaded while scanning or running contract validation.

| Files | Upstream immutable source | Terms |
| --- | --- | --- |
| sarif-2.1.0.json | [OASIS SARIF commit 1742a253](https://github.com/oasis-tcs/sarif-spec/blob/1742a253eb654bf8a4ed7c60eaef7412b2c23553/sarif-2.1/schema/sarif-schema-2.1.0.json) | [OASIS repository terms](vendor/SARIF-LICENSE.md) |
| bom-1.5.schema.json | [CycloneDX commit 26870571](https://github.com/CycloneDX/specification/blob/268705713f7096049b94bff0ad7a069ed693c350/schema/bom-1.5.schema.json) | Apache-2.0, [license](vendor/CycloneDX-LICENSE) |
| spdx.schema.json | [Same pinned CycloneDX commit](https://github.com/CycloneDX/specification/blob/268705713f7096049b94bff0ad7a069ed693c350/schema/spdx.schema.json) | See embedded license identifiers and CycloneDX license |
| jsf-0.82.schema.json | [Same pinned CycloneDX commit](https://github.com/CycloneDX/specification/blob/268705713f7096049b94bff0ad7a069ed693c350/schema/jsf-0.82.schema.json) | See embedded copyright/Apache-2.0 notice |

`vendor/SHA256SUMS.json` records SHA-256 of every vendored schema/license file. The contract test checks these digests and registers only local resources; an unregistered reference returns an error instead of loading a file or URL. The pinned validator is `github.com/santhosh-tekuri/jsonschema/v5 v5.3.1` (Apache-2.0, no transitive module requirements); it is imported only by `_test.go`, not the CLI. This version supports both required schema drafts. The Go module checksum is recorded in go.sum.

To update: retrieve a reviewed immutable upstream revision, retain license notices, inspect the schema diff and referenced resources, update digests and source links, then run positive/negative contract tests offline. Do not silently follow latest schemas or expand the loader to arbitrary URLs. A schema-valid report can still have semantic mistakes; coverage, identity and inventory assertions complement validation.
