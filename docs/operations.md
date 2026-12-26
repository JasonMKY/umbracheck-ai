# UmbraCheck AI operations guide

Use this pilot with a trusted local operator and one authorized environment per private state directory. The endpoint watch can run by itself. Stream monitoring needs a sensor or a trusted event producer. The collector never probes hosts or executes the contents of a log. The two optional guards apply only to services that explicitly integrate them.

## Start here

Run `uv run --frozen umbracheck-ai start` in the checkout. Press Enter to discuss a fictional incident or see the [chat guide](chat.md). Type `/menu` for the previous launcher. Options 2 and 3 open a temporary file review or a static MCP configuration check. The review displays up to five recent findings and explains the latest one. These options leave no persistent workspace to query. For saved results, use the commands below.

[Endpoint watch](#endpoint-watch) · [Connect a feed](#start-passive-monitoring) · [Reports](#investigations-and-reports) · [Analyst MCP](#read-only-analyst-mcp) · [TCP guard](#tcp-service-quarantine)

## Prove the installation first

From the source checkout, run the following commands with Python 3.12 and uv.

```sh
uv sync --frozen
uv run --frozen python examples/hunt.py
uv run --frozen python examples/defense.py
```

The first example uses a temporary database, 40 training flows and two held-out flows. It checks that a separate MCP client reads an alert before the input stream closes. The second uses an isolated HTTP service on 127.0.0.1 and sends empty requests to a test handler. Neither example changes a firewall or requires a sensor, credentials or elevated privileges.

## Endpoint watch

To watch a single machine you administer, run this command. It takes an initial snapshot, then checks for new TCP listeners every five seconds. Stop with Ctrl+C. No inbound port is opened by the watcher.

```sh
uv run --frozen umbracheck-ai ops endpoint
```

The startup line confirms the initial listener count. Expect a JSON finding on a new bind and a heartbeat every 60 polls. Existing listeners at startup form the baseline. Restarting resets it. Use `--polls 3` for three polls or `--interval 10` to check every ten seconds. An optional `--asset` IP identifies this host locally and defaults to 127.0.0.1. Local observations have a separate synthetic peer alias. They cannot establish that a remote client opened a port.

The [Windows IP Helper API](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) and [Linux procfs tables](https://docs.kernel.org/networking/proc_net_tcp.html) provide the local socket snapshot. The ledger records the TCP port and a keyed observation digest. The watcher never probes another host. Polling can miss short-lived listeners or a process taking over a socket with the same bind address and port. Namespace and permission limits apply. A listener alone does not establish reachability.

To watch metadata for a single existing regular file on any supported Python platform, replace the path below. Omit `--file-only` on Windows or Linux to watch both the file and listeners.

```sh
uv run --frozen umbracheck-ai ops endpoint --file-only --watch approved-config.json
```

The file check observes changes in device, inode, size, modification time, mode or presence. It never reads the file contents or stores the path. Symlinks and other nonregular files stop monitoring. A change that preserves all tracked metadata can be missed. Keep the chosen path in a trusted directory away from the ledger and outputs. Use one file per workspace to distinguish findings. This is a change signal, not a file integrity guarantee.

## Start passive monitoring

Use an unprivileged identity with read access to approved logs. Run one stream per process. On Linux, substitute the actual path for the sensor you already run. Use a new state directory outside source control. The default is `~/.umbracheck`. These examples share the default state so another terminal can query it.

```sh
tail -n 0 -F /var/log/suricata/eve.json | uv run --frozen umbracheck-ai ops monitor
```

Alternatively, for a JSON-formatted Zeek connection log, use the following command.

```sh
tail -n 0 -F /opt/zeek/logs/current/conn.log | uv run --frozen umbracheck-ai ops monitor
```

On Windows with PowerShell and a local sensor feed, use a private directory with restrictive Windows ACLs. Set the path to your JSON lines file.

```powershell
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Get-Content -LiteralPath "C:\Sensors\eve.json" -Encoding utf8 -Tail 0 -Wait | uv run --frozen umbracheck-ai ops monitor
```

These commands follow new lines only. Stop with Ctrl+C. For a finite export, run `uv run --frozen umbracheck-ai ops monitor --file approved.ndjson`. For a separate workspace, put `--state /private/path` immediately after `ops` on every command. Use local storage. Keep the workspace outside the checkout and separate from the lab.

Each finding goes to standard output as one JSON line. Use an approved local sink. Invalid input generates bounded warnings on standard error. Finite input returns a summary, with exit code 2 if any rows were invalid. The collector stores valid records even when another row fails. It ignores unsupported EVE event types. It has no durable stream cursor, retention schedule or log rotation manager. Check intake freshness, file permissions, backlog, dropped data, disk space and rotation behavior. A quiet stream is not evidence of safety.

### Wazuh and Microsoft Defender

Use an approved export or a stream of the supported records. There is no sign-in to a vendor account, download of remote telemetry or bidirectional sync. Verify the mapping and orientation with your own sensor version first.

```sh
uv run --frozen umbracheck-ai ops monitor --file approved.ndjson --investigate
```

The following two synthetic rows illustrate the accepted subset. A real export must be flattened to individual JSON objects, with no surrounding array or wrapper. Forward only approved fields.

```jsonl
{"timestamp":"2025-01-01T12:00:00Z","agent":{"ip":"198.51.100.7"},"data":{"srcip":"192.0.2.19"},"rule":{"level":11,"id":"5710"}}
{"Timestamp":"2025-01-01T12:00:04Z","ActionType":"InboundConnectionAccepted","RemoteIP":"192.0.2.19","LocalIP":"198.51.100.7","LocalPort":23,"Protocol":"Tcp"}
```

- [Wazuh alerts.json](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html) rows at level 10 through 16 become `siem_alert` findings. Lower levels are ignored. Use a decimal string rule ID between 1 and 999999, a source IP and an agent IP. Confirm the agent represents the affected host. Rows missing a required address are invalid.
- [Defender XDR DeviceNetworkEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) rows use the remote IP as peer and local IP as asset. `InboundConnectionAccepted` uses LocalPort and enters service checks. `ConnectionSuccess` uses RemotePort for context and indicator matching only. Other actions are ignored. Check your export for event direction and numeric port type.

Forward the monitor's JSON output to an approved local SIEM collector if needed. Filter on the top-level `finding` key to separate alerts from summary records. Source digests cover your exported row. Preserve the upstream event separately.

## Offline indicators

Supply a local, independently reviewed NDJSON feed. This example uses a documentation address with an illustrative expiry. Choose a short, reviewed lifetime for actual entries.

```json
{"ip":"192.0.2.19","reference":73,"category":"abuse","expires":"2027-01-01T00:00:00Z"}
```

```sh
uv run --frozen umbracheck-ai ops monitor --file approved.ndjson --indicators reviewed.ndjson --investigate
```

The loader accepts up to 10,000 entries and 4 MiB. Each row needs exactly four fields. Use a unique IP literal and unique integer reference from 1 through 4294967295. Categories are `abuse`, `phishing`, `malware` and `botnet`. Supply a timezone on the ISO expiry. Invalid or duplicate entries stop intake before any events are read. Protect feed files like original logs.

Only an exact peer match that is unexpired at both event time and intake raises `peer_indicator`. The saved reference, category and expiry describe the match at intake. They do not guarantee that the IP was listed when a historical event occurred. The index loads once. Restart the monitor to replace it. Previously stored rows are never rescored. Recheck ownership, validity and corroborating evidence before acting. No third-party lookup or automatic denial takes place.

## Data contract and privacy

Each input must be one UTF-8 JSON object per line, at most 65,536 bytes including newline. Require numeric Unix seconds or an ISO timestamp with an explicit timezone. Duplicate keys, invalid IP addresses, invalid types and times over five minutes ahead of the local clock are rejected. Resolve clock skew upstream.

| Producer | Supported observations | Required fields |
|---|---|---|
| [Suricata EVE](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) | alert and flow | timestamp, event_type, src_ip, dest_ip and alert.signature_id for alerts. Supply proto and dest_port for service checks. Optional flow.bytes_toserver and flow.bytes_toclient. |
| [Zeek JSON conn.log](https://docs.zeek.org/en/current/reference/logs/conn.html) | connection | ts, id.orig_h, id.resp_h, id.resp_p, proto. Optional orig_bytes and resp_bytes. |
| Operator adapter | Identity, endpoint or agent events | ts, source, event, peer and asset. Both addresses must be IP literals. |

An adapter can supply the following normalized record. This example uses documentation addresses.

```json
{"ts":1740000000,"source":"agent","event":"scanner_child","peer":"192.0.2.5","asset":"198.51.100.4"}
```

- `idp` accepts `failure`, `success`, `grant` and `revoke`.
- `agent` accepts `scanner_child`, `unexpected_gateway`, `tool_change` and `policy_denial`.
- `endpoint` accepts `new_admin`, `new_listener`, `guard_disabled` and `malware_alert`.
- `guard` accepts `failure`, `success`, `would_limit`, `limited`, `denied` and `capacity`.

An upstream producer must determine those labels. A record alone never establishes authorship, authority or successful enforcement. The monitor does not install an EDR agent, connect directly to an identity provider, capture packets or fingerprint AI frameworks.

Only normalized fields, local HMAC aliases for IP addresses, source row digests, rule evidence, timestamps, sequence numbers and review states are stored. The input digest covers the exact JSON line without CR/LF. Exact repeats in one workspace are coalesced, including training records. Preserve original logs separately in an approved evidence system. A digest or alias can still be sensitive. Protect the database, alias key, outputs and backups. Use encrypted storage. On POSIX the state directory must belong to the process user and must have no group or other access. Never sync it to GitHub. A person who controls this account could change both the ledger and its local head.

## Detection engineering and machine learning

The monitor assesses each supported event as it arrives. Numeric priorities run from 1 (review) to 3 (urgent investigation). They express action priority, not probability. Open [telemetry.py](../src/umbracheck_ai/telemetry.py) for all rule identifiers and recommendations and [ledger.py](../src/umbracheck_ai/ledger.py) for the joins and scoring. Extend [the regression suite](../tests/test_operations.py) with both a counterexample and an expected alert.

Examples include an IDS alert, a burst of five failed logins followed by a successful login, a privilege grant following a sign-in, eight distinct destination ports, or an agent launching a scanner and contacting an unexpected model gateway. Correlation considers up to 128 earlier observations in a 60-second event-time window for the same peer and asset. Authentication joins require the same source. NAT, delayed delivery, clock errors, legitimate scans and concurrent users can produce misleading conclusions. No retroactive rescoring occurs.

Train only on independently reviewed benign connections. Never let the incoming stream train itself. Use a fresh workspace when replacing a model.

```sh
uv run --frozen umbracheck-ai ops train --reviewed --file known-good.ndjson
```

- **Service rarity.** After 32 training flows for an asset and transport, score a destination port with a smoothed distribution over the latest 4,096 matching training records. At five bits of surprise, flag `rare_service`.
- **Transfer anomaly.** Learn from up to 128 training samples for the same sensor type, destination, transport and port. With at least 32 samples, compare the two log-scaled directional byte counts against the three closest examples. A third-neighbor Euclidean distance of four or more raises `volume_outlier`. The record includes the three reference IDs and distance. Missing byte counts leave this check inactive.
- **Limitations.** A large legitimate backup can trigger a finding. An attacker operating within normal ranges can go undetected. Thresholds are starting points. These are local statistical checks without an external model API. No rule or model can request enforcement.

## SOC, incident response and forensic review

Use a second terminal. Replace 42 with a finding's sequence number. The following are separate operator actions.

```sh
uv run --frozen umbracheck-ai ops status
uv run --frozen umbracheck-ai ops hunt --minimum 2 --limit 20
uv run --frozen umbracheck-ai ops hunt --rule agent_chain
uv run --frozen umbracheck-ai ops case 42
uv run --frozen umbracheck-ai ops triage 42 investigating
uv run --frozen umbracheck-ai ops verify
uv run --frozen umbracheck-ai ops export /private/evidence.ndjson
```

Hunts support exact `--peer` and `--asset` aliases, `--since` in Unix seconds and `--before` for descending sequence pagination. A case returns up to 32 nearby records within five minutes on either side and ten latest reviews. Status counts historical findings, including resolved ones. A human can append `investigating`, `benign`, `resolved` or `reopened`. Preserve the finding, review source evidence and verify outcomes independently before closure.

Export uses a new path and streams normalized evidence. Reports and exports stage data in a private temporary file beside the destination, then publish only after successful writing and verification (for exports). Existing paths are never replaced. Use a private directory on local storage with hard-link support and restrictive Windows ACLs where applicable. An interrupted process normally removes its temporary file; an abrupt termination may leave a `.umbracheck-*.tmp` file that needs operator cleanup. Accept only a successful exit. Preserve the returned sequence count and head digest independently. Use `ops verify --head SAVED_DIGEST` on the unchanged snapshot. A later append changes the head. The hash chain can flag editing, reordering or loss against an independently saved head. It cannot authenticate a sensor, recover discarded content or establish legal chain of custody. Verify large stores during a maintenance window as full scans may delay writes.

## Investigations and reports

Use `ops monitor --investigate` to include a structured investigation with every incoming finding. You can also review a stored case, print the latest brief or save one to a new private file. Substitute the sequence number in your own results for 7.

```sh
uv run --frozen umbracheck-ai ops investigate 7
uv run --frozen umbracheck-ai ops report
uv run --frozen umbracheck-ai ops report 7 --output incident-7.md
```

The report ranks hardening checks by priority, identifies supporting records, gives a possible benign explanation and describes how to verify each control. An existing output file is never replaced. Keep reports outside the checkout. A local report uses deterministic templates and includes trained model distances when available. No model service is called.

The [investigator](../src/umbracheck_ai/investigation.py) uses the focus finding and up to 31 nearby findings for the same peer and asset within five minutes on either side. It flags truncation. Each sequence requires strictly increasing event times within 300 seconds from its first to last stage. Checks cover a failed login burst followed by access and a grant, access followed by control loss, scanner activity followed by gateway use, control loss followed by a malware alert, and a SIEM alert followed by an unusual transfer. The login and grant sequence requires linked supporting records from the same source. Only the latest review status per finding counts. Benign and resolved findings stay visible but leave the active sequence and hardening analysis. Previous stream outputs never change. Regenerate the report after a review.

## Read-only analyst MCP

Initialize the workspace with the monitor first. Use an approved client, since an external client can transmit the results to its provider. The server uses stdio and selects its state directory at startup. No tool takes a command, path or destination URL.

```json
{
  "mcpServers": {
    "umbra-operations": {
      "command": "uv",
      "args": ["run", "--frozen", "--directory", "/absolute/umbracheck-ai", "umbracheck-ai", "ops", "serve"]
    }
  }
}
```

Select the `security_assistant` prompt for general conversation with local security tools. Use `ask_analyst` for supported questions and pass the returned focus number for follow-ups. Ask the analyst client to use `soc_overview` to check freshness, `detection_rules` to inspect priorities, `hunt_events` to find related observations, `review_incident` to explain a finding and `hardening_review` for control gaps. Include a plausible benign cause and missing evidence. The client cannot write reviews, train the model, read raw logs or change a block through these tools.

Use `investigate_stages` to get the ordered evidence and ranked checks, or `incident_report` for the Markdown brief. For AI-assisted writing, select the [MCP prompt](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts) `draft_incident_report` and supply the finding number as text. The server assembles a prompt from the brief without raw messages, file paths or IP aliases. Your chosen client and model perform the drafting. Only proceed with an approved data destination. Timestamps, ports, rule IDs and references can still be sensitive. Verify every citation and keep the generated draft separate from source evidence.

For static hardening review, run `uv run --frozen umbracheck-ai ops audit /path/to/approved-config.json`. It checks a local JSON `mcpServers` mapping for transport, authentication declarations, broad scopes, secret handling and local command review. It never runs those commands. The report identifies entries by position only. Missing declarations warrant investigation and do not prove a vulnerability.

## Opt-in login protection

Use only on a direct-client, single-worker [ASGI](https://asgi.readthedocs.io/en/stable/specs/www.html) service that returns 401 for a failed POST and 2xx for a successful login. Confirm the application route is exact and accessible only through the guard. With [Uvicorn](https://uvicorn.dev/settings/), disable proxy header handling with `--no-proxy-headers`. Never rely on user-supplied forwarded addresses. Do not put this implementation behind a proxy, shared gateway or load balancer. For shared addresses, one user's failures could affect others.

```python
from umbracheck_ai.guard_http import LoginGuard

# Replace the sample asset address with your service address.
guarded_app = LoginGuard(
    app, path="/signin", asset="192.0.2.10", direct_peer=True,
    threshold=8, window=60, ttl=60, enforce=False,
    exclude=("192.0.2.90/32",),
    on_event=queue.put_nowait,
)
```

Here `app` is your existing ASGI app and `queue` is an operator-owned, bounded local queue. The optional callback receives IP addresses. Protect it and pass JSON rows to a local monitor if permitted. Do not block the event loop. The [runnable guard example](../examples/defense.py) uses a disposable local ledger for testing.

Start with observation only. Review the threshold, alternate paths, maintenance exclusions, proxy behavior, callback failures and rollback with the service owner. Set `enforce=True` only after approval and safe testing. The example threshold starts a 60-second restriction after eight 401 responses. A subsequent matching POST receives 429 with Retry-After before authentication. No other path is denied. The timer expires without renewal on denial. Roll back immediately with `guarded_app.release(peer_ip)` in a trusted operator process holding that instance, or redeploy in observation mode. Existing requests can still finish. Entries expire in memory and reset on restart. Limits are per worker with a default capacity of 4,096 peers. New peers can bypass the guard when full. Monitor `bypassed`, `sink_errors` and capacity signals.

Only direct app responses drive the guard. A fabricated input event, MCP request, risk score or LLM output cannot block traffic. There is no firewall management, account lockdown, system isolation or network-wide prevention.

## TCP service quarantine

Run `uv run --frozen python examples/quarantine.py` to exercise observation, an approved hold and immediate release on a disposable loopback service. The [example](../examples/quarantine.py) never changes the host firewall.

For an existing, direct-client, single-process asyncio TCP service, wrap its connection handler before starting the server. Only the trusted service operator should hold this gate instance. The example policy below uses documentation addresses and observation mode.

```python
from umbracheck_ai.quarantine import PeerQuarantine

gate = PeerQuarantine(
    direct_peer=True,
    eligible=("192.0.2.19", "192.0.2.20"),
    protected=("192.0.2.20/32",),
    max_seconds=60,
    enforce=False,
)
# In the existing service startup, pass gate.wrap(handler) to asyncio.start_server.
# In a trusted local operator context only, simulate a hold and roll it back.
gate.hold("192.0.2.19", 30)
gate.release("192.0.2.19")
```

Specify up to 256 eligible unicast addresses. Protected ranges take precedence. Exclude management, shared, proxy and recovery addresses. Observe `would_refuse` first. With service-owner approval, construct a new instance using `enforce=True` and require the operator to call `gate.hold(peer, seconds, approved=True)` on that instance. Approval is an explicit programming precondition. The embedding service must handle operator authentication, independent approval and audit. Never expose this method to clients, models or log processors.

The guard closes a held peer's new connection before the wrapped handler runs. The TCP handshake may already have completed. Existing connections, other listeners, other workers and other protocols remain unaffected. Monitor `refused` and verify service impact independently. The configured upper bound cannot exceed 300 seconds. New traffic cannot renew the hold. Call `gate.release(peer)` for immediate rollback. Holds also clear on expiry or process restart. Do not rely on this guard for machine isolation, upstream filtering or shared gateways.

## Before wider deployment

Measure false positives, missed incidents, sensor health, sustained load, retention, user impact and recovery on authorized traffic. Include independent security review and exercise rollback under failure. The included tests establish specific functional outcomes only. See [NIST incident response guidance](https://csrc.nist.gov/pubs/sp/800/61/r3/final) for planning context. This project has no certification or independent production evaluation.
