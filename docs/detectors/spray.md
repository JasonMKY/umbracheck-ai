# Broad authentication failures

[ASSUMPTION] Identity · replay · unvalidated hypothesis. Candidate mapping [T1110.003](https://attack.mitre.org/techniques/T1110/003/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — IdP actor and subjects. Group inside one authorized partition only.

**Review rule** — Five failed subjects within a minute. Compare adjacent timestamps and independent context before escalation. Alternative explanation — SSO outage.

**Failure modes** — Shared exit can produce false positives. Distributed client paths can hide the pattern.

**Synthetic validation** — Vary number of distinct accounts. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
