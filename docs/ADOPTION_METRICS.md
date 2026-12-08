# Privacy-preserving adoption metrics

**Proposed North Star:** number of voluntarily confirmed developer/team workflows that perform meaningful repository inspections in at least three of the last four weeks. A meaningful inspection includes reviewed findings or an acknowledged coverage limitation and informs a decision. CI runs alone do not establish value. This metric is not currently measured and cannot be inferred globally without consent.

| Funnel | Signal and collection | Limits / current status |
| --- | --- | --- |
| Discovery | Maintainer-visible GitHub traffic/referrers; optional aggregate documentation counts; public stars | Traffic access not checked, all baselines unavailable here; stars are interest, not usage |
| Acquisition | Release asset download counts, package-manager public indicators, voluntary Action installs | No releases at baseline; downloads include bots/retries and are not unique people |
| Activation | Opt-in observed first scan, install success count/all attempts, time to useful result, comprehension check | Not measured; no event collection in CLI |
| Retention | Monthly voluntary cohort survey, participating CI repositories' repeat runs, reported upgrades | Selection bias and attrition disclosed; private and offline use invisible |
| Quality | Confirmed useful findings, false-positive reports, scan failures, coverage gaps and benchmark regressions | Issues are an incomplete denominator; distinguish unsupported from failed |
| Community | External contributors, issues/PRs, first-response latency and repeat contributors | No issues/PRs returned at assessment; maintainer/bot activity separated |

Publish measured, estimated and unavailable fields separately. No estimates are currently justified for active users or retention. Public code search for Action references can be an adoption proxy, with duplicate forks and stale workflows removed; it cannot measure execution. Do not send code, filenames, dependency names or stable machine identifiers as telemetry.

## Initial hypotheses, not commitments

Recruit five observed installers in the first month; aim for four independent completions and a median time to useful result at or below 60 seconds under recorded normal conditions. Recruit three consenting workflow pilots by day 60, and seek two reporting recurring meaningful use by day 90. These small counts guide learning, not statistical success claims. Revisit after actual failure modes and maintainer capacity are known.

Offer a voluntary issue form/survey recording version, OS, install method, elapsed time, understood finding category and whether the user intends to repeat. Source sharing is optional; ask for inert reproducers. Explain purpose and retention; proposed survey retention is 90 days followed by aggregate summaries, subject to owner approval. Opt-out/deletion must be possible. No mandatory account, telemetry or background network traffic.

Review monthly: compare hypotheses with observed denominators, identify the largest funnel loss, change one priority with evidence and record it in PRODUCT_ADOPTION_ROADMAP.md. Do not optimize stars at the expense of correctness.
