# API denial transitions

[ASSUMPTION] Initial access · planned · unvalidated hypothesis. Candidate mapping [T1190](https://attack.mitre.org/techniques/T1190/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — API gateway and app. Group inside one authorized partition only.

**Review rule** — Denials followed by unexpected acceptance. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Client upgrade.

**Failure modes** — Valid retry can produce false positives. Gateway gaps can hide the pattern.

**Synthetic validation** — Remove success from the trace. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
