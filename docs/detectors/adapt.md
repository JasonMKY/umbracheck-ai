# Change after block

[ASSUMPTION] Discovery · replay · unvalidated hypothesis. Candidate mapping [T1595](https://attack.mitre.org/techniques/T1595/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Block and route labels. Group inside one authorized partition only.

**Review rule** — Different route shortly after denial. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Fallback client.

**Failure modes** — Automatic retry can produce false positives. Lost link across gateways can hide the pattern.

**Synthetic validation** — Compare identical and changed routes. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
