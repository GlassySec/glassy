# glassbox detection content

Detections for glassbox's security events in your SIEM (Phase C, C7c). Licensed **Apache-2.0**, like glassbox: written for glassbox, nothing copied from SigmaHQ or vendor rule sets.

| Path | What |
|---|---|
| `sigma/rules/` | Sigma rules (spec 2.x), `logsource: product: glassbox`, over the canonical security event (`crates/core/schemas/security-event.v1.json`). They're the source of truth. |
| `sigma/tests/` | For every rule, `<rule>.positive.ndjson` and `<rule>.negative.ndjson`: synthetic canonical events it must and must not fire on. CI checks both, for every rule (`crates/core/tests/sigma.rs`). |
| `sigma/pipelines/` | pySigma processing pipelines mapping canonical field names to each SIEM's (Splunk HEC fields, Sentinel's `Glassbox_CL`, Elastic's `glassbox.*`). |
| `sentinel/glassbox-dcr.json` | ARM template: the `Glassbox_CL` table and a `kind: Direct` DCR for the Logs Ingestion API. |
| `sentinel/hunting.kql` | Hunting queries for `Glassbox_CL`. |
| `splunk/glassbox_overview.xml` | A Splunk dashboard (Simple XML): decisions over time, top blocked rules, approvals and response times, integrity events. |

## Generating SIEM queries

The workflow `.github/workflows/content.yml` (run it by hand from the Actions tab) installs `sigma-cli` and the Splunk, Kusto and Elasticsearch backends, runs `sigma check`, and converts every rule with the pipelines here into Splunk searches, Sentinel KQL and Elastic queries, uploaded as an artifact. Commit the output under `generated/` once you've reviewed it.

The rules use only Sigma features those backends support: field equality, `startswith`, lists, `and`/`or`/`not`, and `event_count` and `temporal_ordered` correlations.
