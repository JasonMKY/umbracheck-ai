# Trust boundaries and abuse tests

The following table covers the training lab. For the [operations pilot](operations.md), trust the local host, database owner and selected sensor paths. Treat telemetry as untrusted input. Forged labels, incomplete feeds, clock skew and baseline poisoning can distort alerts. The read-only analyst server cannot call the separate HTTP guard. Its enforcement assumes a trustworthy direct peer address and one worker. Shared addresses, missing observations and exhausted capacity can cause false positives or bypass.

[ASSUMPTION] The attacker controls event text, timestamps and labels. The model can be wrong. Trust the host, reviewed package, fixed tool catalog, operator clock, separately controlled signing key, locally pinned issuer key and public-key fingerprint. Do not give a model local shell or human key access. The lab is single-user. External deployment is outside this boundary.

| Threat | Control and test in tests/test_lab.py | Residual or production gate |
|---|---|---|
| Spoofing and fake authorized test | Signed registry, pinned public key, no event-based grant. test_forged and test_scope_and_log. | Protect key ownership, registry rotation and identity mapping independently. |
| Tampering | Canonical plan digest, exact scope, journal chain and head verification. test_scope_and_log and test_expiry_binding. | A local administrator can replace the database and anchor. Require external checkpoints before reliance. |
| Repudiation | Serial request, signed approval, apply and undo history. test_roundtrip. | No multi-reviewer identity or immutable off-host record. |
| Information leakage | Drop notes, hash aliases, return fixed text errors and log only codes, trace and span IDs. test_untrusted_note and test_bad_input. | Stable hashes can be guessed. No production secrets or personal data. Verify host/client logs separately. |
| Denial of service | Bounded files, input lengths, per-tool throttles, nonblocking lock, no remote mutation. test_burst and test_load. | Network admission, process restarts and aggregate quotas require an external gateway. |
| Elevation and confused deputy | T3 refusal, deny list, action and asset binding, approver CLI outside MCP, no request-supplied file paths. test_twin_requests_do_not_share_authority and test_scope_and_log. | Same-OS-user compromise defeats key separation. Separate accounts or hardware custody required for deployment. |
| Telemetry injection | Drop free text before analytics, schema checks, explicit trust warning. test_forged, test_bad_input. | Structured event forgery still causes false signals. Require independent sources. |
| Tool poisoning | Service loads a fixed manifest. Static inventory flags unsafe pairs and suspicious description text. test_catalog_and_operations. | Description checks are heuristic. No dynamic registration or remote discovery. |
| Excessive agency and approval replay | Dry-run default and serialized single-use grant. test_roundtrip, test_competing_claims, test_expiry_binding. | Approved actions affect the simulation only. Expired scopes require manual disposal of the lab. |
| Output exfiltration and SSRF | No generic URL fetch. Sink accepts only a constant local identifier. No raw tool bodies logged. test_isolation and test_sdk_and_stdio. | A future connector must independently restrict DNS, IP, origin, redirect, audience and outbound fields. |
| Token confusion and cross-origin calls | Pinned key, issuer, subject, scope, expiration and audience. SDK transport checks. test_http. | No authorization server is bundled. Live issuer, TLS lifecycle and revocation integration need independent testing. |
| Cross-case or false closure | Fresh database, explicit session linkage, ordered events, no automatic closure. test_fresh_case_store and test_verdict_independent. | Different sources may use conflicting IDs. Add tenant-level access tests before multi-tenancy. |

Do not grant access to production data or use a lab signature as authority. The adversarial tests exercise local controls, not third-party products. Stop after a forged grant, cross-customer disclosure, unsupported closure or unaccounted effect. Preserve local evidence, revoke access, isolate the test instance and require independent retest.
