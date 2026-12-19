# Training lab adapter boundary

For actual sensor intake see [operations](operations.md). This page describes the isolated lab only.

[VERIFIED: code, 18 December 2026] Start with `examples/events.ndjson` or its CSV twin. Use `umbracheck-ai inspect --inbox examples --format csv`. Only the exact basenames events.csv and events.ndjson are accepted from the trusted CLI. The MCP interface never accepts a path. Include normalized synthetic IDs and epoch seconds. Source labels cover web, api, idp, process and network. See `src/umbracheck_ai/events.py` for the closed enumeration. Never include raw messages, cookies or secrets. Only the local simulator handles a blocklist projection and a generic event envelope. The only webhook sink is lab://review. Real delivery is disabled by construction.

[ASSUMPTION] A subsequent connector implements read_batch(cursor, limit), map_event(row), capabilities(), preview(scoped_plan), apply(signed_intent), verify(observation) and undo(receipt). Keep read and write identities separate. Pin each integration to an owned tenant out of band. Require exact issuer, recipient, asset, expiration and idempotency key. Test event gaps, pagination, clock skew, redaction, hostname and resolved-address restrictions, no redirects and no automatic retries of uncertain effects. Do not implement active checks.

Proposed sequence after partner validation: Elastic or OpenSearch and Wazuh exports, Splunk and Microsoft Sentinel, cloud WAF or security-group observation, then Entra ID or Okta session evidence. Implement only the most requested pair. Adapter interfaces and community fixtures stay open.

## Offline refresh

[VERIFIED: snapshot, 18 December 2026] The CISA ID list is dated 17 December. Enterprise ATT&CK 20.1 is reduced to candidate technique names. A single demonstration CVE has NVD publication and EPSS fields. Consult the sources before release. No event is uploaded or enriched online.

A maintainer may stage four independently reviewed public JSON files named kev.json, att.json, epss.json and nvd.json. The final two must be single-record responses for CVE-2021-44228. From an empty staging directory, run the installed `umbracheck-ai refresh --inbox /absolute/reviewed-feeds`. It writes a new snapshot.json once. Inspect licenses, dates, hashes, field types and the reduced diff before manually promoting it and rerunning the tests. It never updates a running service.

[VERIFIED: source metadata and access, 18 December 2026]

- CISA, [Known Exploited Vulnerabilities catalog mirror](https://github.com/cisagov/kev-data), snapshot 17 December 2026.
- MITRE, [ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data), Enterprise 20.1.
- NIST, [NVD CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228), 10 December 2021.
- FIRST, [EPSS data](https://www.first.org/epss/data) and [dated lookup](https://api.first.org/data/v1/epss?cve=CVE-2021-44228&date=2026-12-18). A dated score is not an allegation about a particular asset.
