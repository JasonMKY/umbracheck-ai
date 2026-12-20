```text
█  █  █   █  █▀▀▄  █▀▀▀▄  ▄▀▀▄  ▄▀▀▀  █  █  █▀▀▀  ▄▀▀▀  █  ▄▀     ▄▀▀▄  ▀█▀
█  █  █▀▄▀█  █▄▄▀  █▄▄▄▀  █  █  █     █▄▄█  █▄▄   █     █▄▀       █  █   █
█  █  █   █  █  █  █ ▀▄   █▀▀█  █     █  █  █     █     █▀▄       █▀▀█   █
▀▄▄▀  █   █  █▄▄▀  █   █  █  █  ▀▄▄▄  █  █  █▄▄▄  ▀▄▄▄  █  ▀▄     █  █  ▄█▄
```

<p align="center"><strong>UmbraCheck AI · A general-purpose chat assistant for everyday tasks and security operations</strong></p>
<p align="center">
  <a href="https://github.com/JasonMKY/umbracheck-ai/actions/workflows/ci.yml"><img alt="Build and tests" src="https://github.com/JasonMKY/umbracheck-ai/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://www.python.org/downloads/"><img alt="Python 3.12 to 3.14" src="https://img.shields.io/badge/Python-3.12–3.14-3776AB?logo=python&amp;logoColor=white"></a>
  <a href="docs/clients.md"><img alt="Docker optional" src="https://img.shields.io/badge/Docker-optional-2496ED?logo=docker&amp;logoColor=white"></a>
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/License-Apache_2.0-238636"></a>
  <a href="https://github.com/JasonMKY/umbracheck-ai/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/JasonMKY/umbracheck-ai?style=flat&amp;logo=github"></a>
</p>
<p align="center">
  <a href="#quickstart">Get started</a> · <a href="docs/chat.md#choose-a-provider">AI providers</a> · <a href="docs/chat.md">Chat guide</a> · <a href="docs/operations.md">Live monitoring</a> · <a href="docs/operations.md#read-only-analyst-mcp">Analyst MCP</a> · <a href="https://github.com/JasonMKY/umbracheck-ai/actions/workflows/demo.yml">GitHub demo</a>
</p>

Ask UmbraCheck AI to draft a message, explain a technical topic or help plan your day. Then ask “Which alerts need attention?” and follow the evidence from a sign-in to a privilege change, all in the same conversation.

**General AI chat** supports 13 provider options and works with existing MCP chat clients. **Built-in security chat** works immediately with supported questions and a fictional case. It needs no API key. You choose when to connect a model or open real evidence.

## Video demo

Watch UmbraCheck AI investigate a fictional sign-in alert and draft an incident report in this 58-second offline walkthrough.

https://github.com/user-attachments/assets/e45408ab-c5ee-4b5f-b8a2-9fead8bb8149

## Quickstart

**On Windows**, [install uv](https://docs.astral.sh/uv/getting-started/installation/#winget), [download the ZIP](https://github.com/JasonMKY/umbracheck-ai/archive/refs/heads/main.zip), extract it, then double-click **Start-UmbraCheck.cmd**. Type **/connect** to choose a provider, or press **Enter** to investigate a sample case.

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

## Try a conversation

| You ask | UmbraCheck does |
|---|---|
| “Show urgent alerts” | Lists high-priority findings with record numbers |
| “Investigate #6” | Explains why the successful sign-in stood out |
| “What should I do next?” | Suggests checks for the selected finding |
| “Write an incident report” | Builds a timeline and hardening checklist |
| “Help me plan a workshop” | Uses your connected model for a general conversation |

The first launch downloads dependencies. Type `/help` to explore, `/menu` for file review and MCP configuration checks, or `/exit` to finish. The original walkthrough is still available with `start --demo`.

### Turn on general AI chat

Type **`/connect`**, select a provider by number and follow the prompts. Use **`/providers`** to see the choices without connecting.

| Where to chat | Available options |
|---|---|
| Hosted API | OpenAI, Anthropic, Google Gemini, DeepSeek, OpenRouter, ModelScope, xAI |
| Local server | Ollama, LM Studio, llama.cpp, vLLM, Jan.ai |
| Custom | Your own OpenAI-compatible Chat Completions endpoint |

For example, use `/connect gemini` to enter a model ID and a key at a hidden prompt. Use `/connect lmstudio` to pick a model from a running local server. Switching providers clears conversation history and case previews. Use `/offline` to disconnect.

For a local test with [Ollama](https://ollama.com/download), run the following from the checkout.

```sh
ollama pull qwen2.5:0.5b
uv run --frozen umbracheck-ai chat --provider ollama --model qwen2.5:0.5b
```

[Find API key settings and server addresses](docs/chat.md#choose-a-provider), [connect your MCP client](docs/chat.md#connect-an-existing-mcp-chat-client) or [open a private workspace](docs/chat.md#work-with-your-own-evidence). General messages go to the provider you choose. For private cases in the terminal, use `/preview` before `/explain` or `/discuss`. Keep secrets out of prompts.

> **Pilot v0.5.0** · Chat cannot execute commands, change the ledger, start monitoring or block traffic. The login and TCP guards remain separate, opt-in service integrations. Verify evidence and model suggestions before acting.

## Choose a workflow

| I want to… | Start here |
|---|---|
| Watch my endpoint | [Watch TCP listeners on Windows or Linux, or track one file](docs/operations.md#endpoint-watch) |
| Connect a sensor or SIEM | [Read Suricata, Zeek, Wazuh or Defender JSON lines](docs/operations.md#start-passive-monitoring) |
| Detect unusual traffic | [Train on reviewed flows](docs/operations.md#detection-engineering-and-machine-learning) and [match an offline indicator feed](docs/operations.md#offline-indicators) |
| Investigate and respond | [Follow multi-stage findings, review hardening steps and save a report](docs/operations.md#investigations-and-reports) |
| Work with an AI assistant | [Connect eight read-only tools and two prompts](docs/operations.md#read-only-analyst-mcp) |
| Test protection safely | [Limit failed logins](docs/operations.md#opt-in-login-protection) or [quarantine one peer on one TCP service](docs/operations.md#tcp-service-quarantine) |
| Check a detection | [Run the tests](#run-the-checks) or [try the synthetic MCP lab](#try-the-training-lab) |

## What about AI-assisted attacks?

Misuse of AI security tools can leave evidence in multiple systems. UmbraCheck AI can correlate supplied agent process and model gateway observations. It cannot determine which framework was used or prove malicious intent. Authorized scans and backups can also trigger findings.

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

For an authorized telemetry workspace, use the [eight read-only operations tools](docs/operations.md#read-only-analyst-mcp). The example below starts the separate synthetic lab.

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
