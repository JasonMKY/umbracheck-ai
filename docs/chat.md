# Chat with UmbraCheck AI

The same terminal can help you draft an email, learn a concept, investigate an alert and plan a response. A connected language model handles general conversation. The local security engine answers supported evidence questions without one. The label above each reply identifies its source.

## Start in a minute

From the checkout, run `uv run --frozen umbracheck-ai start`. On Windows, double-click **Start-UmbraCheck.cmd** after [installing uv](https://docs.astral.sh/uv/getting-started/installation/). The first setup downloads dependencies. Press Enter to review a fictional sign-in sequence, then ask follow-ups.

| Try saying | What happens |
|---|---|
| Show urgent alerts | Lists priority 3 findings, including reviewed ones |
| Investigate #6 | Selects the sign-in that followed five failures |
| Why was it flagged? | Gives supporting record IDs, detection names and review steps |
| Show the timeline | Puts related findings in UTC order |
| What should I do next? | Suggests response and evidence preservation steps |
| How can I prevent this? | Identifies hardening and verification steps |
| Write an incident report | Builds a local Markdown brief |
| Find failed logins | Hunts for the login burst rule |
| Check CVE-2021-44228 | Checks the date-stamped, bundled CISA KEV snapshot |

The last selected finding stays in focus until you change it. A search selects its most recent result. The summary uses nearby records for the same peer and asset. Shared addresses and legitimate changes can also explain a match. Ask for a timeline and confirm the source evidence before escalating.

## Choose how to chat

### Ollama on this computer

Install [Ollama](https://ollama.com/download) and choose a model your computer can run. For a small connectivity test, try [Qwen2.5 0.5B](https://ollama.com/library/qwen2.5:0.5b). Review its terms before downloading. Use a model evaluated for your setting before relying on its advice.

```sh
ollama pull qwen2.5:0.5b
uv run --frozen umbracheck-ai chat --ollama qwen2.5:0.5b
```

You can also type `/connect` in the chat and choose an installed model by number. To remember a preference for later launches, set `UMBRA_OLLAMA_MODEL` to its name in your environment. Use `--offline` to start disconnected.

UmbraCheck connects to the [Ollama chat API](https://docs.ollama.com/api/chat) at 127.0.0.1 on port 11434. It ignores cloud-tagged entries and entries with remote metadata when listing models. Only use a trusted local server. For local-only operation, [disable Ollama cloud features](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features) on the server with `OLLAMA_NO_CLOUD=1` and restart it. Loopback alone cannot establish where an installed server processes data.

### OpenAI API

Configure `OPENAI_API_KEY` outside the repository using your approved environment or secret manager. Pass an available [Responses API](https://developers.openai.com/api/docs/guides/text) model ID in place of `MODEL_ID`.

```sh
uv run --frozen umbracheck-ai chat --openai MODEL_ID
```

This is an explicit connection to api.openai.com. API usage may incur charges. Requests set `store` to false. Review the provider's [data controls](https://developers.openai.com/api/docs/guides/your-data) before sending any sensitive message. The key alone never enables a connection. Keep it out of prompts, shell arguments, issues, shared configuration and logs.

### Try everyday conversation

With either model connected, try “Help me plan a 30-minute team meeting” followed by “Make it more informal.” Or ask “Explain multi-factor authentication to a new employee” followed by “Turn that into a short email.” To send a question directly to the model even when its wording matches a local shortcut, use `/ask` followed by the message.

General conversation keeps up to six previous exchanges in memory. Messages outside the built-in shortcuts go to the selected model. Never paste credentials, private logs or customer information. A basic secret filter catches some recognizable patterns only. A model can make mistakes. It receives no shell, tool, file or enforcement privileges.

## Work with your own evidence

Choose one approved source at launch. Without a source, chat always starts with seven fictional records, even if a real workspace already exists.

```sh
uv run --frozen umbracheck-ai chat --workspace
uv run --frozen umbracheck-ai chat --state /private/operations
uv run --frozen umbracheck-ai chat --file approved.ndjson
```

`--workspace` reads the default operations ledger. `--state` selects a different existing ledger. Both open read-only and can see new findings from a separate monitor. `--file` imports [supported JSON lines](operations.md#data-contract-and-privacy) into a temporary database. It prints accepted, invalid, duplicate and ignored counts. The database is removed on normal exit. File review does not train a baseline. Use `/menu` for the previous file review and static MCP configuration checks.

### Share one case with an approved model

Ordinary model chat receives your own messages and prior general replies. Local queries never automatically insert case evidence. For case analysis, start the session with a model flag or use `/connect`.

1. Use `/alerts` and `/case 7`, replacing 7 with your finding number.
2. Type `/preview`. Review the exact evidence summary and confirm the selected provider is approved. It includes the scope, focus number, up to eight nearby finding IDs, rule names, priorities and review states. It excludes raw logs, file paths, IP aliases, timestamps and digests.
3. For one answer, use `/explain Explain the most likely benign cause`. For follow-ups, type `/discuss`, then ask your questions. Each discussion turn sends the reviewed summary, your question and up to three prior case exchanges. The prompt changes to the case number.
4. Type `/end` to discard discussion history. A local slash command also leaves the discussion. A change to the selected summary stops the next case request. Preview again to resume.

Private sources require a matching preview before starting either mode. The default fictional exercise skips this prerequisite. The client rejects case drafts with missing or unknown #N references. A valid reference number does not prove the model interpreted the observation correctly. Compare with `/report`. Generated answers never enter the ledger or general chat history.

## Connect an existing MCP chat client

A client with its own language model can run the read-only assistant without a separate Ollama or OpenAI connection in UmbraCheck. Replace the project path in this example. For Windows, use a path such as `C:/Projects/umbracheck-ai`.

```json
{
  "mcpServers": {
    "umbracheck-chat": {
      "command": "uv",
      "args": ["run", "--frozen", "--directory", "/absolute/umbracheck-ai", "umbracheck-ai", "chat", "--mcp"]
    }
  }
}
```

Choose the `security_assistant` prompt or ask the client to call `ask_analyst` with “Show urgent alerts” and then pass the returned focus number to “Why was it flagged?” This server supports eight read-only tools, two prompts and no independent model calls. The default MCP exercise is temporary. Append `--workspace` only when the client is authorized for the real ledger. Client-side model providers may receive tool results directly. The terminal preview controls do not apply to external clients. See the [operations interface](operations.md#read-only-analyst-mcp) and the separate [training lab](../README.md#try-the-training-lab).

## Quick reference

| Command | Purpose |
|---|---|
| `/help`, `/status`, `/monitor` | Examples, event counts and monitoring instructions |
| `/alerts`, `/urgent`, `/case 7` | Select a finding without changing the ledger |
| `/timeline`, `/why`, `/next`, `/harden`, `/report` | Follow a case through investigation and review |
| `/rules`, `/rules auth_burst`, `/hunt auth_burst` | List detections, explain a rule or find matching records |
| `/verify`, `/cve CVE-2021-44228` | Verify local ledger consistency or consult the offline snapshot |
| `/connect`, `/ask TEXT`, `/offline` | Select Ollama, send a general message or disconnect |
| `/preview`, `/explain`, `/discuss`, `/end` | Control the evidence sent to a model |
| `/clear`, `/exit` | Reset in-memory selection and conversation or close the session |

For a script, run `uv run --frozen umbracheck-ai chat --offline --ask "What happened?"`. Shell history and process listings may retain arguments. Clear only resets the current in-memory conversation. It cannot erase terminal scrollback, provider records or a ledger. If your model is unavailable, type `/offline` to keep using local checks. Use `start --menu` to open the earlier launcher or `start --demo` to replay the original exercise.

The manual [local AI integration workflow](../.github/workflows/chat.yml) downloads a pinned Ollama container and a small test model on a disposable GitHub runner. It uses two fictional prompts followed by a local investigation. No provider keys are needed. The test checks transport and conversation handling. It does not evaluate the model's factual accuracy.
