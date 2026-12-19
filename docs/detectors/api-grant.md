# New API client grant

[ASSUMPTION] Initial access · planned · unvalidated hypothesis. Candidate mapping [T1098](https://attack.mitre.org/techniques/T1098/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Client ID and consent audit. Group inside one authorized partition only.

**Review rule** — New app grant near unusual use. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Approved rollout.

**Failure modes** — Migration can produce false positives. Missing consent stream can hide the pattern.

**Synthetic validation** — Change grant age. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
