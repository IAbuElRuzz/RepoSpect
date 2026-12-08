# Enterprise readiness — demand-led options

RepoSpect is an early local CLI, not an enterprise service. Private local checkouts can already be scanned without source upload; authenticated remote acquisition is not implemented. No organization policy service, RBAC, SSO, support SLA or independently reviewed production assurance exists.

## Minimum pilot package

Identify a named intake/platform owner and a specific recurring workflow before implementation. Candidate minimum: signed verified binary; offline operation test; explicit trusted policy outside target repo; reviewed baseline bound to tool/schema/commit; auditable decision export; documented coverage/resource limits; installation instructions for the pilot's actual platform; monitored disclosure and named support contact. Use existing report storage and SIEM/artifact systems rather than a new dashboard. P24 captures discovery; P25 gates production claims.

| Requirement | Direction and prerequisite |
| --- | --- |
| Private repository intake | Local checkout now; explicit credential acquisition later, never credential helper discovery from target |
| Self-hosted / air-gapped | CLI first; signed offline artifacts and optional DB bundles with freshness/trust metadata |
| Organization policies / reviewed baselines | File-based, versioned, auditable; precedence and repository distrust after P13 |
| Custom rules | Declarative bounded rules after independent demand; no executable target plugins |
| Internal registries / offline advisories | Explicit network allowlist and update provenance; distinguish unavailable/stale from clean |
| Central reporting / security platforms | Export/import stable JSON/SARIF into existing systems before any server |
| RBAC / SSO | Only for a separately approved optional management service; irrelevant to a standalone local scan |
| Compliance evidence | Export evidence/provenance and limits, never claim certification from a scan |
| Stable APIs/SDKs | Version schemas first; stabilize Go API only after consumer feedback and compatibility tests |

## Business model options

Support/training and integration assistance impose the least architectural burden and preserve local independence. A self-hosted management layer could be considered if multiple paying pilots need shared policy/reporting. Hosted analysis conflicts with the default privacy proposition unless optional and explicitly consented. Open-core requires a separate product/community decision; do not remove or paywall existing functionality. Maintain Apache-2.0; no commercial change is approved here.

Enterprise expansion is contingent on installation trust, accuracy evidence and recurring pilot value, not a checklist of speculative services.
