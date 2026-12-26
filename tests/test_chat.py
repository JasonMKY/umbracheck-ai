"""No provider account, remote calls or real telemetry required."""

import asyncio
import json
import os
import sys
from contextlib import ExitStack, closing
from unittest.mock import MagicMock

import pytest
from mcp import Client, StdioServerParameters

from umbracheck_ai import chat, chat_model
from umbracheck_ai.advisor import route
from umbracheck_ai.chat_model import Assistant, ModelError
from umbracheck_ai.cli import main
from umbracheck_ai.ledger import Ledger
from umbracheck_ai.welcome import BANNER, sample


@pytest.fixture
def demo():
    with ExitStack() as stack:
        db, scope, _ = chat.open_source(stack, None, None)
        assert not db.writer and not db.key
        yield chat.Conversation(db, scope)


@pytest.fixture
def fake(monkeypatch):
    calls = []

    def request(provider, payload=None, *, token="", base_url=None):
        if payload is None:
            return {
                "models": [
                    {"name": "local:latest"},
                    {"name": "remote:cloud"},
                    {"name": "hidden", "remote_host": "remote"},
                    {"name": "bad\x1b"},
                ]
            }
        calls.append((provider, payload, token))
        if provider == "ollama":
            return {"message": {"content": "Sample reply #7"}}
        return {
            "status": "completed",
            "output": [
                {"type": "reasoning"},
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": "Sample reply #7"}],
                },
            ],
        }

    monkeypatch.setattr(chat_model, "request", request)
    return calls


def test_conversation(demo):
    assert "Fictional demo" in demo.reply("")
    assert "#5, #6, #7" in demo.reply("What happened?")
    assert "Urgent" in demo.reply("Show urgent alerts")
    assert "Five failed" in demo.reply("Investigate #5")
    assert "auth_burst" in demo.reply("Why was it flagged?")
    assert "#5" in demo.reply("Show the timeline")
    assert "Preserve" in demo.reply("What should I do next?")
    assert "MFA" in demo.reply("How can I prevent this?")
    assert "Incident review #5" in demo.reply("Write an incident report")
    assert "#7" in demo.reply("latest alert")
    assert "7 records, 3 findings" in demo.reply("/status")
    assert "local ledger head" in demo.reply("Verify the evidence")
    assert "snapshot dated" in demo.reply("Check CVE-2021-44228")
    assert "auth_burst" in demo.reply("Show detection rules")
    assert "Elevated" in demo.reply("Explain auth_burst")
    assert "#5" in demo.reply("Find failed logins")
    assert "#6" in demo.reply("hunt success_after_failures")
    assert "#7" in demo.reply("/hunt grant_after_login")
    assert "No matching" in demo.reply("Show new ports")
    assert "ops endpoint" in demo.reply("How do I monitor my network?")
    assert "cannot execute" in demo.reply("Please block this address")
    assert "/connect" in demo.reply("Write me a poem about rain")
    assert "Hello" in demo.reply("hi")
    assert "/ask" in demo.reply("/help")
    assert "one line" in demo.reply("x\n/exit")
    assert "one line" in demo.reply("q" * 3001)
    assert "one line" in demo.reply("\x1b[31m")
    for question in (
        "/hunt invalid",
        "/rules missing",
        "/cve X",
        "/run test",
        "/case 999",
        "/case -5",
        "/case 0",
    ):
        assert chat.safe_reply(demo, question)
    assert demo.local.db.head()[0] == 7


@pytest.mark.parametrize(
    "question,expected",
    [
        ("Why was alert #6 flagged?", ("why", "6")),
        ("Investigate case 5", ("case", "5")),
        ("Show a timeline for #6", ("timeline", "6")),
        ("Write a report on #6", ("report", "6")),
        ("How do I respond to #6?", ("next", "6")),
        ("How do I harden #6?", ("harden", "6")),
        ("Write a song about rain", None),
        ("What is a SOC analyst?", None),
    ],
)
def test_intents(question, expected):
    assert route(question) == expected


def test_general_history_and_evidence(demo, fake):
    assert chat_model.installed() == ["local:latest"]
    bot = Assistant("ollama", "local", key="not-sent")
    demo.switch(bot)
    assert "No ledger context" in demo.reply("Help plan a garden")
    assert "Sample reply" in demo.reply("Tell me more")
    assert fake[-1][2] == ""
    assert len(fake[-1][1]["messages"]) == 4
    assert "garden" in str(fake[-1][1]["messages"])
    assert "auth_burst" not in str(fake)
    demo.reply("Show my alerts")
    assert "why" in demo.reply("/help")
    assert "AI case draft" in demo.reply("/explain Explain IT to a beginner")
    prompt = fake[-1][1]["messages"]
    assert "Explain IT" in str(prompt) and "garden" not in str(prompt)
    assert "auth_burst" in str(prompt) and len(prompt) == 2
    assert "auth_burst" not in str(bot.history)
    for n in range(8):
        demo.reply(f"/ask Question {n}")
    assert len(bot.history) == 12 and "garden" not in str(bot.history)
    assert "auth_burst" not in str(fake[-1])
    demo.reply("/clear")
    assert not bot.history and demo.local.focus is None
    assert "No model" in demo.reply("/offline")
    assert demo.model is None


def test_private_case_requires_fresh_preview(tmp_path, fake):
    root = tmp_path / "ops"
    with closing(Ledger(root, writer=True)) as writer:
        sample(writer)
        originals = writer.hunt()
        before = writer.head()
    with ExitStack() as stack:
        db, scope, _ = chat.open_source(stack, root, None)
        assistant = Assistant("openai", "unit-test", key="private-key")
        c = chat.Conversation(db, scope, assistant)
        assert "No case data" in c.reply("/explain")
        assert "#7" in c.reply("/preview")
        assert not fake
        c.reply("Investigate #6")
        assert "No case data" in c.reply("/explain")
        c.reply("/preview")
        with closing(Ledger(root, writer=True)) as writer:
            writer.triage(6, "resolved")
        assert "No case data" in c.reply("/explain")
        preview = c.reply("/preview")
        assert "resolved" in preview
        assert "AI case draft" in c.reply("/explain")
        assert "No case data" in c.reply("/explain")
        assert len(fake) == 1
        provider, payload, key = fake[0]
        assert provider == "openai" and key == "private-key" and payload["store"] is False
        assert not assistant.history
        for field in ("peer", "asset", "digest", "raw_hash", "ts"):
            assert str(originals[0][field]) not in str(payload)
        assert db.head()[0] == before[0] + 1
        c.reply("Help write a note")
        assert "auth_burst" not in str(fake[-1])


def test_reject_invented_citations_and_credentials(monkeypatch, demo):
    model = Assistant("openai", "test", key="fake")
    demo.switch(model)

    def no_request(*args, **kwargs):
        raise AssertionError("unexpected provider call")

    monkeypatch.setattr(chat_model, "request", no_request)
    assert "secret" in chat.safe_reply(demo, "api_key=sample")
    assert "secret" in chat.safe_reply(demo, "password: sample")
    assert "cannot execute" in demo.reply("Quarantine the host")
    assert "Local evidence" in demo.reply("Show alerts")
    for text in ("Looks safe.", "See #999", "See #6 and #10000"):
        monkeypatch.setattr(chat_model, "extract", lambda *args, reply=text: reply)
        monkeypatch.setattr(chat_model, "request", lambda *args, **kwargs: {})
        assert "lacked valid" in chat.safe_reply(demo, "/explain")
    assert not model.history


def test_transport(monkeypatch):
    connection = MagicMock()
    monkeypatch.setattr(chat_model.http.client, "HTTPSConnection", connection)
    monkeypatch.setattr(chat_model.http.client, "HTTPConnection", connection)
    response = connection.return_value.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"message":{"content":"hello"}}'
    payload = {"model": "example"}
    assert chat_model.request("openai", payload, token="credential")["message"]
    connection.assert_called_once_with("api.openai.com", port=None, timeout=90)
    method, path, body, headers = connection.return_value.request.call_args.args
    assert path == "/v1/responses" and method == "POST" and json.loads(body) == payload
    assert headers["Authorization"] == "Bearer credential"
    chat_model.request("ollama")
    method, path, body, headers = connection.return_value.request.call_args.args
    assert (method, path, body) == ("GET", "/api/tags", None) and "Authorization" not in headers
    chat_model.request("ollama", payload)
    assert connection.return_value.request.call_args.args[1] == "/api/chat"
    response.status = 302
    with pytest.raises(ModelError, match="302"):
        chat_model.request("ollama", payload)
    response.status = 200
    for invalid in (
        b'{"error":"confidential"}',
        b"not json",
        b"1",
        b"X" * (chat_model.MAX_BODY + 1),
    ):
        response.read.return_value = invalid
        with pytest.raises(ModelError) as err:
            chat_model.request("ollama", payload)
        assert "confidential" not in str(err.value)
    connection.return_value.request.side_effect = TimeoutError
    with pytest.raises(ModelError, match="OpenAI request failed"):
        chat_model.request("openai", payload, token="private")
    with pytest.raises(ModelError):
        chat_model.request("openai", payload, token="bad\nkey")


def test_provider_errors(fake):
    assert chat_model.clean("hi\u202e\x1b\x9b") == "hi"
    for provider, name in (("openai", "test"), ("ollama", "local:cloud"), ("ollama", "bad name")):
        with pytest.raises(ModelError):
            Assistant(provider, name)
    for provider, reply in (
        ("ollama", {}),
        ("ollama", {"message": {"tool_calls": [{}]}}),
        ("openai", {"status": "incomplete"}),
        ("openai", {"status": "completed", "output": []}),
    ):
        with pytest.raises(ModelError):
            chat_model.extract(provider, reply)
    assert "shortened" in chat_model.extract("ollama", {"message": {"content": "A" * 6100}})


def test_cli_and_interactive(tmp_path, monkeypatch, capsys, fake):
    def run(*args):
        monkeypatch.setattr(sys, "argv", ["umbracheck-ai", *map(str, args)])
        main()
        return capsys.readouterr().out

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("UMBRA_OLLAMA_MODEL", "local")
    assert "Fictional demo" in run("chat", "--ask", "What happened?")
    assert "No ledger" in run("chat", "--ask", "Write a plan")
    assert "built-in mode" in run("chat", "--offline", "--ask", "Review a recipe")
    with pytest.raises(SystemExit, match="OPENAI_API_KEY"):
        run("chat", "--openai", "test", "--ask", "Write a plan")
    with pytest.raises(SystemExit, match="Cannot read"):
        run("chat", "--state", tmp_path / "none", "--ask", "/status")
    assert not (tmp_path / "none").exists()
    source = tmp_path / "private"
    source.write_text(
        '{"ts":1740000000,"source":"agent","event":"tool_change","peer":"192.0.2.1","asset":"192.0.2.2","note":"secret"}\ninvalid'
    )
    text = run("chat", "--file", source, "--ask", "/report")
    assert "1 invalid" in text and "Temporary import" in text and "secret" not in text
    assert "Incident review #1" in text and "Incident review #7" not in text
    source.write_text("")
    with pytest.raises(SystemExit, match="No findings"):
        run("chat", "--file", source, "--ask", "What happened?")
    assert "guided demo" in run("start", "--demo")
    with pytest.raises(SystemExit) as incompatible:
        run("start", "--demo", "--menu")
    assert incompatible.value.code == 2
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(chat.shutil, "get_terminal_size", lambda: os.terminal_size((80, 24)))
    answers = iter(
        ["", "/menu", "0", "/connect", "ollama", "1", "Write a thank you note", "/offline", "/exit"]
    )
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    terminal = run("start", "--offline")
    assert "Back in chat" in terminal and "Sample reply" in terminal and BANNER in terminal


def test_stdio_chat_server():
    async def run():
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "umbracheck_ai.cli", "chat", "--mcp"]
        )
        async with Client(params) as client:
            assert "Fictional" in str(await client.get_prompt("security_assistant"))
            tools = (await client.list_tools()).tools
            assert len(tools) == 8 and all(t.annotations.read_only_hint for t in tools)
            for question, expected in [
                ("Investigate #7", "privilege"),
                ("Show the timeline", "#5"),
                ("/explain", "No model"),
                ("/case 1", "Check the finding"),
            ]:
                result = await client.call_tool("ask_analyst", {"question": question, "focus": 7})
                assert expected in result.structured_content["answer"]
            assert (await client.call_tool("ask_analyst", {"question": "", "focus": -1})).is_error

    asyncio.run(run())


def test_discussion_isolated(demo, fake):
    bot = Assistant("openai", "test", key="example")
    demo.switch(bot)
    demo.reply("Help plan a garden")
    assert "Discussing #7" in demo.reply("/discuss")
    assert "AI case draft" in demo.reply("Explain in one sentence")
    assert "garden" not in str(fake[-1])
    assert "Sample reply" in demo.reply("Tell me more")
    assert "Explain in one sentence" in str(fake[-1])
    assert "selected summary" not in str(bot.history)
    assert "Tell me more" not in str(bot.history)
    assert "ended" in demo.reply("/end")
    assert not demo.followups and not demo.context
    demo.reply("And how often should I water it?")
    assert "garden" in str(fake[-1]) and "auth_burst" not in str(fake[-1])
    demo.reply("/discuss")
    demo.reply("Explain the case")
    demo.reply("/case 5")
    assert not demo.context and demo.local.focus == 5 and not demo.followups


def test_private_discussion_ends_on_change(tmp_path, fake):
    root = tmp_path / "analysis"
    with closing(Ledger(root, writer=True)) as writer:
        sample(writer)
        with closing(Ledger(root)) as reader:
            c = chat.Conversation(reader, "Private workspace", Assistant("ollama", "local"))
            assert "No case data" in c.reply("/discuss")
            c.reply("/preview")
            c.reply("/discuss")
            for n in range(5):
                c.reply(f"Test question {n}")
            assert len(c.followups) == 6
            assert len(fake) == 5
            writer.triage(7, "benign")
            assert "summary changed" in c.reply("What else?")
            assert len(fake) == 5
            assert not c.context and not c.followups


def test_unavailable_model(demo, monkeypatch):
    def unavailable(*args, **kwargs):
        raise ModelError("Unavailable")

    monkeypatch.setattr(chat_model, "request", unavailable)
    assert "Unavailable" in chat.connect(demo, "ollama")
    assert "#7" in demo.reply("What happened?")
    monkeypatch.setattr(chat_model, "request", lambda *_, **kw: {"models": []})
    assert "No local models" in chat.connect(demo, "ollama")
