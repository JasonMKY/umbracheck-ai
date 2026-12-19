# Runtime child classification

[ASSUMPTION] Agent runtime · replay · unvalidated hypothesis. Candidate mapping [T1046](https://attack.mitre.org/techniques/T1046/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — EDR parent and child class. Group inside one authorized partition only.

**Review rule** — MCP or agent parent and scanner-class child label. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Approved lab job.

**Failure modes** — Wrapper process can produce false positives. Missing process tree can hide the pattern.

**Synthetic validation** — Substitute a sanctioned parent. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
