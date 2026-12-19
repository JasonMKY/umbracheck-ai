# Persistence after response

[ASSUMPTION] Privilege · replay · unvalidated hypothesis. Candidate mapping [T1098](https://attack.mitre.org/techniques/T1098/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Revocation and subsequent account activity. Group inside one authorized partition only.

**Review rule** — New key, token, account or alternate path after response. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Key rotation.

**Failure modes** — Planned recovery can produce false positives. Unobserved sibling app can hide the pattern.

**Synthetic validation** — Remove the post-response activity. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
