# glassbox detection content: changelog

The content pack is versioned on its own (`VERSION`), independently of glassbox.

## 0.1.0 (2026-12-08)

- First set of Sigma rules (`logsource: product: glassbox`): secret sent to an unexpected destination after possible prompt injection; secret seen then sent; self-protection triggered; hooks removed or switched off; enforcement gaps; session history reset; repeated blocks in one session (correlation); first contact with a domain right after a secret read (correlation); approvals answered suspiciously fast.
- Positive and negative fixtures for every rule, checked in CI.
- pySigma processing pipelines for Splunk, Microsoft Sentinel (`Glassbox_CL`) and Elastic.
- A Splunk dashboard, Sentinel hunting queries, and the Sentinel DCR template.
