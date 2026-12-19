# Failure to success transition

[ASSUMPTION] Identity · replay · unvalidated hypothesis. Candidate mapping [T1110.004](https://attack.mitre.org/techniques/T1110/004/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — IdP subject and outcome. Group inside one authorized partition only.

**Review rule** — Multi-account errors then a matching success. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Partner retries.

**Failure modes** — Shared NAT can produce false positives. Missing success logs can hide the pattern.

**Synthetic validation** — Move success to another subject. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
