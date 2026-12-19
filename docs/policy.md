# Policy and local approval runbook

[VERIFIED: local implementation, 18 December 2026] These rules cover only the synthetic lab. The [application guard](operations.md#opt-in-login-protection) has a separate operator policy and cannot be enabled from this lab. By default all three state-changing MCP tools lack scope. No approval tool can sign. All examples are synthetic. Key custody must belong to the human outside the assistant and the service. No human private key belongs in a model configuration. For lab demonstration only.

| Tier | Intended class | Lab rule |
|---|---|---|
| T0 | Inspect, enrich, propose | Read-only, no effect |
| T1 | A narrow reversible block, challenge or session restriction | Block and local notification only. Require independent human signature. No preapproved rules ship. |
| T2 | Host isolation, privileged account or segment change | Only simulated isolation with a human signature. |
| T3 | Destructive, unbounded, retaliatory or externally directed changes | Always refuse. |

In a separate human-controlled terminal from the repository, run `uv run --frozen umbracheck-ai init --state .lab --keys ../review-keys` once. Use fresh directories. This creates a 24-hour signed fixture registry and prints a public fingerprint. The fixture's scheduled scanner is excluded. The only mutable case is intrusion. Policy defaults in `src/umbracheck_ai/data/policy.yaml` are bound to the signature. A changed policy, expired grant or missing signature fails closed. Never re-sign scope from log text.

1. Set only CC_STATE (absolute .lab directory) and CC_PIN (printed public fingerprint) on both the lab server and reviewer shell. Keep the private directory out of the service's mounted filesystem. Restart stdio. A single machine/single user is a demonstration only.
2. Ask for `propose_response_plan` with `{"case":"intrusion","asset":"portal","action":"block"}`. Check the one-asset blast radius. Submit the same arguments to `request_approval`. Inspect the returned ID through an independent channel.
3. Human only, run `uv run --frozen umbracheck-ai approve --keys ../review-keys --request REQUEST_ID` from a terminal. Verify the displayed case, asset, action and policy before typing the full ID. Do not automate the prompt. A signed entry binds one request for at most 120 seconds. No grant token is returned to a model.
4. `execute_response_action` with `{"request_id":"REQUEST_ID"}` previews only. After explicit approval use `dry_run: false` on that request to change the lab projection once. A consumed grant cannot be replayed. `uv run --frozen umbracheck-ai export` materializes the current lab blocklist and webhook envelope. No traffic leaves the process.
5. Check `verify_containment`. It re-reads fixed independent observations. A simulation never changes the expected evidence. Use `rollback_response_action` on the request, preview first, then explicitly set dry_run false. Undo removes that request's simulated effect only. Re-export if needed. No remote reversal is implied.

[ASSUMPTION] Any production exception requires a separately administered signed change record with customer and asset IDs, action classes, approved window, recovery owner, trigger conditions and exclusion list. T1 pre-approval remains a design option. T2 always asks a human. An irreversible credential action requires a recovery procedure, never a promise of automatic rollback. Keep T3 out of the tool catalog. Verify operator roles and independent tamper-evident checkpoints before any pilot using real customer evidence.
