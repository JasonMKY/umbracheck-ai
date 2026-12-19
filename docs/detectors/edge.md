# Application control alert

[ASSUMPTION] Initial access · replay · unvalidated hypothesis. Candidate mapping [T1190](https://attack.mitre.org/techniques/T1190/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — WAF classifier and app. Group inside one authorized partition only.

**Review rule** — Application control raises an alert. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Compatibility test.

**Failure modes** — Benign malformed request can produce false positives. No WAF coverage can hide the pattern.

**Synthetic validation** — Compare tagged and untagged events. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
