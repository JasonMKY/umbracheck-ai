# Changelog

## 0.5.0 · Multi-provider chat · 19 December 2026

- Choose among seven hosted APIs, five local servers and a custom Chat Completions endpoint. See the [provider guide](docs/chat.md#choose-a-provider).
- Use `/providers`, `/connect` or `--provider NAME --model ID`. The OpenAI and Ollama shortcuts remain available.
- Keep credentials separate. Starting a switch clears the previous model history, case discussion and preview. Private case sharing still needs a preview.
- Test each provider with simulated responses, check local discovery over loopback and exercise two interfaces on one real Ollama model in the manual workflow.

## 0.4.0 · Conversational assistant · 19 December 2026

- Open chat from `start` and the Windows launcher. Use `/menu` or `start --menu` for the previous interface. `start --demo` and the default stdio server still work.
- Add multi-turn Ollama and OpenAI chat. Keep general history and explicitly selected case discussions separate. No provider is enabled by default.
- Ask about findings, timelines, responses, hardening, detection rules, evidence integrity and bundled CVEs locally. Read a workspace or temporarily import JSON lines.
- Add the `security_assistant` prompt, `ask_analyst` tool and `chat --mcp` for approved MCP clients. The training lab remains separate.
- Add provider contract tests, an optional real Ollama integration workflow and Windows chat checks.

## 0.3.0 · Guided investigations · 18 December 2026

- Add `start`, a disposable incident walkthrough, local file review and a Windows launcher. Existing stdio startup stays silent.
- Monitor local TCP listeners on Windows and Linux and watch metadata for one chosen file. Accept selected Wazuh and Defender JSON records and an expiring, operator-reviewed IP feed.
- Correlate ordered findings, prioritize hardening checks and generate local Markdown briefs. Two more read-only analyst tools and one prompt support client-assisted drafting.
- Add an opt-in, time-limited TCP service guard and a loopback example covering observation, refusal and release. No host firewall changes.
- Preserve version 0.2 workspaces. New observations may carry indicator metadata. Reingesting an identical source row still skips it.

## 0.2.0 · Operations pilot · 18 December 2026

- Add passive Suricata and Zeek JSON intake, operator-supplied structured events, local anomaly detection, evidence timelines, append-only reviews and integrity checks.
- Add five read-only operations tools under `ops serve` and an optional ASGI login guard. Existing lab commands stay isolated from live data.
- Add a streaming MCP example and a disposable HTTP exercise. See the [operations guide](docs/operations.md) for setup, assumptions, limits and rollback.

## Project rename · UmbraCheck AI

- The repository, Python distribution and console command now use `umbracheck-ai`. Python imports use `umbracheck_ai`. The MCP server identifies itself as **UmbraCheck AI** and exposes resources under `umbracheck-ai://lab/`.
- Existing clones can run `git remote set-url origin https://github.com/JasonMKY/umbracheck-ai.git` and `git pull --ff-only` on main. Run `uv sync --frozen`, update the client command and path, then restart the client. Existing `CC_` settings and all 21 tool names are unchanged.
- The read-only example now checks simulated agent activity and sample MCP permissions before reviewing session outcomes.

## 0.1.0 · local candidate · 18 December 2026

GitHub-first documentation, a manual four-case MCP replay workflow, synthetic event loaders and scenario corpus, 14 replay checks, session outcome review, offline references, local response journal, typed MCP tools and an optional read-only HTTP resource server. No public release or compatibility guarantee.
