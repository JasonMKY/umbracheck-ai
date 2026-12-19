```text
██╗ ██╗███╗ ███╗████╗ ████╗   ███╗  ████╗██╗██╗█████╗ ████╗██╗ ██╗   ███╗ ██╗
██║ ██║████████║██╔██╗██╔██╗ ██╔██╗██╔══╝██║██║██╔══╝██╔══╝██║██╔╝  ██╔██╗██║
██║ ██║██╔██╔██║████╔╝████╔╝ █████║██║   █████║████╗ ██║   ████╔╝   █████║██║
██║ ██║██║╚═╝██║██╔██╗██╔██╗ ██╔██║██║   ██╔██║██╔═╝ ██║   ██╔██╗   ██╔██║██║
╚████╔╝██║   ██║████╔╝██║ ██╗██║██║╚████╗██║██║█████╗╚████╗██║ ██╗  ██║██║██║
 ╚═══╝ ╚═╝   ╚═╝╚═══╝ ╚═╝ ╚═╝╚═╝╚═╝ ╚═══╝╚═╝╚═╝╚════╝ ╚═══╝╚═╝ ╚═╝  ╚═╝╚═╝╚═╝
```

<p align="center"><strong>UmbraCheck AI · Local threat hunting and incident response for your terminal</strong></p>
<p align="center">
  <a href="https://github.com/JasonMKY/umbracheck-ai/actions/workflows/ci.yml"><img alt="Build and tests" src="https://github.com/JasonMKY/umbracheck-ai/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://www.python.org/downloads/"><img alt="Python 3.12 to 3.14" src="https://img.shields.io/badge/Python-3.12–3.14-3776AB?logo=python&amp;logoColor=white"></a>
  <a href="docs/clients.md"><img alt="Docker optional" src="https://img.shields.io/badge/Docker-optional-2496ED?logo=docker&amp;logoColor=white"></a>
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/License-Apache_2.0-238636"></a>
  <a href="https://github.com/JasonMKY/umbracheck-ai/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/JasonMKY/umbracheck-ai?style=flat&amp;logo=github"></a>
</p>
<p align="center">
  <a href="#quickstart">Get started</a> · <a href="docs/operations.md">Live monitoring</a> · <a href="docs/operations.md#read-only-analyst-mcp">Analyst MCP</a> · <a href="https://github.com/JasonMKY/umbracheck-ai/actions/workflows/demo.yml">GitHub demo</a>
</p>

UmbraCheck AI turns security events into a timeline, highlights suspicious sequences and recommends checks you can verify. Use it from a terminal or connect an approved AI assistant through the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/). The local demo works without an API key, administrator access or live data.

## Quickstart

**On Windows**, [install uv](https://docs.astral.sh/uv/getting-started/installation/#winget), [download the ZIP](https://github.com/JasonMKY/umbracheck-ai/archive/refs/heads/main.zip), extract it, then double-click **Start-UmbraCheck.cmd**. Press **Enter** for the sample investigation.

**In a terminal** with [uv](https://docs.astral.sh/uv/getting-started/installation/) and Git, try the current main branch in one command.

```sh
uvx --python 3.12 --from git+https://github.com/JasonMKY/umbracheck-ai.git@main umbracheck-ai start
```

For a repeatable setup with the repository lockfile, use the checkout instead. If you already have the project folder, run just the last command from that folder.

```sh
git clone https://github.com/JasonMKY/umbracheck-ai.git
cd umbracheck-ai
uv run --frozen umbracheck-ai start
```

Choose **1** to investigate five failed sign-ins followed by a successful login and a privilege grant. Look for **Incident review #7** and the evidence numbers **#5, #6, #7**. Choose **2** to review an approved JSON lines file, **3** to inspect an MCP configuration or **4** to see monitoring commands. The menu uses disposable storage. The first setup downloads dependencies. Use `start --demo` for a noninteractive run.

> **Pilot v0.3.0** · A finding is a lead. Verify account ownership and original logs before responding. The menu never enables monitoring or blocking. The optional login and TCP guards protect only services that integrate them. No MCP tool or model controls enforcement.

## Choose a workflow

| I want to… | Start here |
|---|---|
| Watch my endpoint | [Watch TCP listeners on Windows or Linux, or track one file](docs/operations.md#endpoint-watch) |
| Connect a sensor or SIEM | [Read Suricata, Zeek, Wazuh or Defender JSON lines](docs/operations.md#start-passive-monitoring) |
| Detect unusual traffic | [Train on reviewed flows](docs/operations.md#detection-engineering-and-machine-learning) and [match an offline indicator feed](docs/operations.md#offline-indicators) |
| Investigate and respond | [Follow multi-stage findings, review hardening steps and save a report](docs/operations.md#investigations-and-reports) |
| Work with an AI assistant | [Connect seven read-only tools and a report drafting prompt](docs/operations.md#read-only-analyst-mcp) |
| Test protection safely | [Limit failed logins](docs/operations.md#opt-in-login-protection) or [quarantine one peer on one TCP service](docs/operations.md#tcp-service-quarantine) |
| Check a detection | [Run the tests](#run-the-checks) or [try the synthetic MCP lab](#try-the-training-lab) |

## What about AI-assisted attacks?

Misuse of AI security tools such as [HexStrike AI](https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/) can leave evidence in multiple systems. UmbraCheck AI can correlate supplied agent process and model gateway observations. It cannot determine which framework was used or prove malicious intent. Authorized scans and backups can also trigger findings.

The default training lab stays separate. It uses fictional events to show why a revocation receipt alone cannot prove access stopped. Its 21 tools and simulated approvals never operate on the live workspace.

## Try the training lab

```sh
uv run --frozen python examples/review.py
```

The example starts a local MCP process over stdio, reviews the agent and tool evidence, then checks four session outcomes. The first setup fetches dependencies. The replay itself runs offline.

| Fictional case | What the app recorded | Expected result |
|---|---|---|
| `intrusion` | Same session accepted after the block | `continued` |
| `denied` | One request from that session denied | `denied_for_observation` |
| `gap` | No subsequent record | `insufficient_evidence` |
| `unrelated` | Denial on a different session | `insufficient_evidence` |

**Run on GitHub** · The workflow also checks the streaming monitor, guided incident review and both temporary service guards. When Actions is enabled, maintainers can open **Actions → Replay the MCP demo → Run workflow** on the default branch. Read the job summary. The [workflow](.github/workflows/demo.yml) takes no user input, requires no repository secrets and starts no persistent service. You can also run it on a fork with Actions enabled. [GitHub instructions](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

## Connect an MCP client

For an authorized telemetry workspace, use the [seven read-only operations tools](docs/operations.md#read-only-analyst-mcp). The example below starts the separate synthetic lab.

Use a trusted local checkout. Replace `/absolute/umbracheck-ai` with your actual project folder. On Windows you can use forward slashes, for example `C:/Projects/umbracheck-ai`. Give your client the full path to uv if it cannot find the executable.

```json
{
  "mcpServers": {
    "umbracheck-ai": {
      "command": "uv",
      "args": ["run", "--frozen", "--directory", "/absolute/umbracheck-ai", "umbracheck-ai", "serve"]
    }
  }
}
```

For Codex, use the corresponding TOML entry.

```toml
[mcp_servers.umbracheck-ai]
command = "uv"
args = ["run", "--frozen", "--directory", "/absolute/umbracheck-ai", "umbracheck-ai", "serve"]
```

If you are upgrading an earlier checkout, run `uv sync --frozen`, update the command and folder in your MCP client, then restart it. The [change log](CHANGELOG.md) lists the new identifiers.

Try this prompt in a connected client.

> Use UmbraCheck AI to compare the intrusion and scanner cases. Explain which events suggest agent involvement, give a benign explanation and check whether the revoked session still worked. Only use read-only tools.

[More client examples, Docker and authenticated HTTP](docs/clients.md)

## Training lab capabilities

[VERIFIED: local build, 18 December 2026] The stdio interface exposes 21 tools, six resources and four prompts. The optional loopback HTTP configuration omits three state-changing tools. [Tool schemas](docs/schemas.json) are exported from the official MCP Python SDK.

| Task | Tools to start with |
|---|---|
| Follow one session | `search_events`, `get_entity_timeline`, `build_incident_timeline` |
| Review behavior and timing | `detect_tempo_anomalies`, `detect_auth_abuse`, `detect_lateral_movement` |
| Inspect a fictional inventory | `assess_exposure`, `lookup_threat_intel`, `audit_mcp_estate` |
| Check benign look-alikes | `list_detection_tests`, `run_detection_test`, `get_coverage_report` |
| Check a response | `propose_response_plan`, `verify_containment`, `generate_incident_report` |

The [catalog](docs/catalog.md) separates 14 executable replay checks, two inventory checks and 11 proposed hypotheses. A cadence match can describe an uptime monitor. These exercises cannot identify a particular actor or establish field accuracy.

## Training lab safety and architecture

```mermaid
flowchart TD
  A["Fictional case"] --> B["In-memory evidence store"]
  B --> C["Behavior checks"]
  D["MCP client"] --> E["Tool validation"]
  E --> C
  C --> F["Outcome and evidence gaps"]
  E --> G["Local simulation proposal"]
  H["Independent human signature"] --> I["Approval check"]
  G --> I
  I --> J["Reversible lab journal"]
```

By default the response tools have no authority to make changes. Only the separate human CLI can sign a simulated request. A claim inside an event cannot grant permission. A signed request can modify the local simulation once. The example never requests approval.

- [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Approval runbook](docs/policy.md)
- [Adapter and offline data guide](docs/adapters.md) · [Evaluation method](docs/evaluation.md) · [Responsible use](RESPONSIBLE_USE.md)

## Run the checks

```sh
uv run --frozen ruff check src tests evals examples
uv run --frozen mypy --strict src
uv run --frozen pytest -q --cov=umbracheck_ai --cov-fail-under=85
uv run --frozen python evals/replay.py
```

[VERIFIED: development environment, 18 December 2026] The implementation uses [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) and the official [Python SDK 2.3.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0). [UNVERIFIED] Production performance and interoperability with individual desktop clients.

## Join the project

Pick a [starter task](docs/starter-tasks.md), read the [contribution guide](CONTRIBUTING.md) and include a benign counterexample. Report sensitive concerns through the [security process](SECURITY.md).

[Roadmap](ROADMAP.md) · [Governance](GOVERNANCE.md) · [Change log](CHANGELOG.md) · [Code of conduct](CODE_OF_CONDUCT.md)

The project code is available under the [Apache License 2.0](LICENSE). Bundled public reference data retain their own terms. See [NOTICE](NOTICE). This independent project has no endorsement from government agencies, vendors or framework authors.
