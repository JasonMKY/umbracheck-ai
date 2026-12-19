"""Contract tests with synthetic credentials only. No external network access."""

import json
import sys
import threading
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import MagicMock

import pytest

from umbracheck_ai import chat, chat_model
from umbracheck_ai.chat_model import SYSTEM, Assistant, extract
from umbracheck_ai.cli import main
from umbracheck_ai.providers import PROVIDERS, ModelError, credentials, endpoint, provider_id

# Deliberately independent of the implementation registry.
ROUTES = {
    "openai": ("api.openai.com", None, "/v1/responses", "OPENAI_API_KEY"),
    "anthropic": ("api.anthropic.com", None, "/v1/messages", "ANTHROPIC_API_KEY"),
    "gemini": (
        "generativelanguage.googleapis.com",
        None,
        "/v1beta/openai/chat/completions",
        "GEMINI_API_KEY",
    ),
    "deepseek": ("api.deepseek.com", None, "/chat/completions", "DEEPSEEK_API_KEY"),
    "openrouter": ("openrouter.ai", None, "/api/v1/chat/completions", "OPENROUTER_API_KEY"),
    "modelscope": (
        "api-inference.modelscope.cn",
        None,
        "/v1/chat/completions",
        "MODELSCOPE_API_TOKEN",
    ),
    "xai": ("api.x.ai", None, "/v1/chat/completions", "XAI_API_KEY"),
    "ollama": ("127.0.0.1", 11434, "/api/chat", ""),
    "lmstudio": ("127.0.0.1", 1234, "/v1/chat/completions", "LM_STUDIO_API_KEY"),
    "llamacpp": ("127.0.0.1", 8080, "/v1/chat/completions", "LLAMA_CPP_API_KEY"),
    "vllm": ("127.0.0.1", 8000, "/v1/chat/completions", "VLLM_API_KEY"),
    "jan": ("127.0.0.1", 1337, "/v1/chat/completions", "JAN_API_KEY"),
    "custom": ("gateway.example", 9443, "/team/v1/chat/completions", "UMBRA_CUSTOM_API_KEY"),
}


@pytest.fixture(autouse=True)
def no_env(monkeypatch):
    for *_, variable in ROUTES.values():
        if variable:
            monkeypatch.delenv(variable, raising=False)
    monkeypatch.delenv("UMBRA_CUSTOM_BASE_URL", raising=False)
    monkeypatch.delenv("UMBRA_OLLAMA_MODEL", raising=False)


@pytest.fixture
def session():
    with ExitStack() as stack:
        db, _, _ = chat.open_source(stack, None, None)
        yield chat.Conversation(db, "Private workspace")


def response(name):
    if name == "openai":
        return {
            "status": "completed",
            "output": [{"type": "message", "content": [{"type": "output_text", "text": "OK #7"}]}],
        }
    if name == "anthropic":
        return {
            "stop_reason": "end_turn",
            "content": [
                {"type": "thinking", "thinking": "hidden"},
                {"type": "text", "text": "OK #7"},
            ],
        }
    if name == "ollama":
        return {"message": {"content": "OK #7"}, "done": True}
    return {
        "choices": [
            {
                "message": {"role": "assistant", "reasoning_content": "hidden", "content": "OK #7"},
                "finish_reason": "stop",
            }
        ]
    }


@pytest.mark.parametrize("name", ROUTES)
def test_provider_request_history_and_case_boundaries(name, monkeypatch, session):
    host, port, path, variable = ROUTES[name]
    monkeypatch.setenv("UMBRA_CUSTOM_BASE_URL", "https://gateway.example:9443/team/v1/")
    for *_, var in ROUTES.values():
        if var:
            monkeypatch.setenv(var, "synthetic-" + var)
    conn = MagicMock()
    reply = conn.return_value.getresponse.return_value
    reply.status = 200
    payloads = [response(name)] * 3
    if name == "ollama":
        payloads.insert(0, {"models": [{"name": "Team/Chat:7b"}]})
    reply.read.side_effect = [json.dumps(row).encode() for row in payloads]
    http, https = (conn, MagicMock()) if host == "127.0.0.1" else (MagicMock(), conn)
    monkeypatch.setattr(chat_model.http.client, "HTTPConnection", http)
    monkeypatch.setattr(chat_model.http.client, "HTTPSConnection", https)
    bot = chat.configure(name, "Team/Chat:7b", interactive=False)
    session.switch(bot)
    assert "OK #7" in session.reply("Plan my workshop")
    assert "OK #7" in session.reply("Make it shorter")
    assert "No case data" in session.reply("/explain")
    assert "#7" in session.reply("/preview")
    assert "OK #7" in session.reply("/explain")
    assert len(bot.history) == 4
    assert conn.call_args.args == (host,)
    assert conn.call_args.kwargs["port"] == port
    assert (https if conn is http else http).call_count == 0
    calls = conn.return_value.request.call_args_list
    if name == "ollama":
        assert calls[0].args[:2] == ("GET", "/api/tags")
        calls = calls[1:]
    assert len(calls) == 3
    for i, call in enumerate(calls):
        method, route, body, headers = call.args
        assert (method, route) == ("POST", path)
        if name == "anthropic":
            assert headers["x-api-key"] == "synthetic-" + variable
            assert headers["anthropic-version"] == "2023-06-01"
            assert "Authorization" not in headers
        elif variable:
            assert headers["Authorization"] == "Bearer synthetic-" + variable
        else:
            assert "Authorization" not in headers
        assert b"synthetic-" not in body and b"hidden" not in body
        assert (b"Plan my workshop" in body) == (i < 2)
        assert (b"grant_after_login" in body) == (i == 2)
        data = json.loads(body)
        assert data["model"] == "Team/Chat:7b"
        if name == "openai":
            assert data["store"] is False and data["instructions"].startswith(SYSTEM)
            messages = data["input"]
        elif name == "anthropic":
            assert data["system"].startswith(SYSTEM) and data["max_tokens"]
            messages = data["messages"]
        else:
            system, *messages = data["messages"]
            assert system["role"] == "system" and system["content"].startswith(SYSTEM)
            assert data["stream"] is False
        assert [m["role"] for m in messages] == (
            ["user", "assistant", "user"] if i == 1 else ["user"]
        )


@pytest.mark.parametrize(
    "value",
    [
        "http://public.example/v1",
        "https://user:secret@private.example/v1",
        "ftp://127.0.0.1/v1",
        "https://server.example/v1?key=secret",
        "https://server.example/#secret",
        "http://127.0.0.1:0",
        "http://localhost.example/v1",
        "http://127.0.0.1:65536/v1",
        "http://[::1",
        "https://server.example/v1/../chat",
        "https://server.example/v1/chat/completions",
        "https://server.example/\nsecret",
        "http://localhost@bad.example",
        "//example.org",
        "",
    ],
)
def test_reject_unsafe_root(value):
    with pytest.raises(ModelError) as exc:
        endpoint("custom", value)
    assert "secret" not in str(exc.value)


def test_provider_isolation(monkeypatch):
    assert set(ROUTES) == set(PROVIDERS)
    for name, spec in PROVIDERS.items():
        assert provider_id(spec.label) == name
        if spec.kind == "hosted":
            with pytest.raises(ModelError, match=spec.key_env):
                chat.configure(name, "test", interactive=False)
            with pytest.raises(ModelError, match="fixed URL"):
                endpoint(name, "https://other.example")
    with pytest.raises(ModelError, match="loopback"):
        endpoint("jan", "https://other.example")
    assert endpoint("custom", "http://[::1]:8080/v1/") == "http://[::1]:8080/v1"
    monkeypatch.setenv("OPENAI_API_KEY", "do-not-forward")
    assert credentials("custom", "https://other.example") == ""
    monkeypatch.setenv("UMBRA_CUSTOM_BASE_URL", "https://first.example")
    monkeypatch.setenv("UMBRA_CUSTOM_API_KEY", "only-for-first")
    with pytest.raises(ModelError, match="destination"):
        chat.configure("custom", "test", "https://second.example", interactive=False)
    monkeypatch.setenv("JAN_API_KEY", "only-for-jan")
    with pytest.raises(ModelError, match="non-default"):
        chat.configure("jan", "test", "http://localhost:1234/v1", interactive=False)


def test_switch_disconnects_and_discards_case_and_chat(session, monkeypatch, capsys):
    calls = []

    def send(provider, payload, **kwargs):
        calls.append((provider, payload))
        return response(provider)

    monkeypatch.setattr(chat_model, "request", send)
    monkeypatch.setenv("OPENAI_API_KEY", "secret-for-test")
    assert "OpenAI" in chat.connect(session, "openai test")
    old = session.model
    session.reply("Plan a garden")
    session.reply("/preview")
    session.reply("/discuss")
    session.reply("Discuss the case")
    assert session.followups and old.history
    values = iter(["3", "CaseSensitive-ID"])
    monkeypatch.setattr("builtins.input", lambda _: next(values))
    monkeypatch.setattr(chat.getpass, "getpass", lambda _: "hidden-test-key")
    assert "Google Gemini" in chat.connect(session)
    assert not old.history and not session.followups and not session.context and not session.preview
    assert "No case data" in session.reply("/explain")
    assert "OK #7" in session.reply("New topic")
    assert calls[-1][0] == "gemini"
    assert "CaseSensitive-ID" in str(calls[-1])
    assert "garden" not in str(calls[-1]) and "grant_after_login" not in str(calls[-1])
    assert "hidden-test-key" not in capsys.readouterr().out
    assert "Unknown provider" in chat.connect(session, "missing name")
    assert session.model is None
    assert "built-in mode" in session.reply("New topic")
    assert len(calls) == 3


def test_hidden_key_fails_closed(monkeypatch, session):
    def no_terminal(_):
        raise chat.getpass.GetPassWarning()

    monkeypatch.setattr(chat.getpass, "getpass", no_terminal)
    assert "Hidden input unavailable" in chat.connect(session, "anthropic test")
    assert session.model is None
    for value in ["sk-" + "a" * 26, "AIza" + "q" * 32, "xai-" + "b" * 20]:
        assert not chat_model.valid_name(value)
        with pytest.raises(ModelError, match="secret"):
            Assistant("jan", "test").ask(value)


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"choices": [None]},
        {"choices": [{"message": {"content": "answer", "tool_calls": [1]}}]},
        {"choices": [{"message": {"content": "truncated"}, "finish_reason": "length"}]},
        {"choices": [{"message": {"reasoning_content": "private"}}]},
    ],
)
def test_reject_incomplete_replies(bad):
    with pytest.raises(ModelError):
        extract("custom", bad)
    with pytest.raises(ModelError):
        extract("anthropic", {"stop_reason": "tool_use", "content": [bad]})


def test_cli_offline_and_legacy(monkeypatch, capsys):
    def run(*args):
        monkeypatch.setattr(sys, "argv", ["umbracheck-ai", "chat", *args])
        main()
        return capsys.readouterr().out

    send = MagicMock(return_value=response("custom"))
    monkeypatch.setattr(chat_model, "request", send)
    monkeypatch.setenv("UMBRA_OLLAMA_MODEL", "preference")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "fake-key")
    listing = run("--providers")
    assert all(spec.label in listing for spec in PROVIDERS.values()) and "fake-key" not in listing
    assert "built-in" in run("--offline", "--ask", "How are you?")
    with pytest.raises(SystemExit):
        run("--model", "demo", "--ask", "Hello")
    with pytest.raises(SystemExit):
        run("--provider", "openai", "--offline", "--ask", "Hello")
    with pytest.raises(SystemExit, match="--model"):
        run("--provider", "gemini", "--ask", "Hello")
    assert not send.called
    assert "OK #7" in run("--provider", "deepseek", "--model", "demo", "--ask", "Write a note")
    assert send.call_args.args[0] == "deepseek"
    assert send.call_args.kwargs["token"] == "fake-key"


def test_compatible_server_over_loopback(monkeypatch):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send_json(self, data):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            received.append((self.path, self.headers.get("Authorization")))
            self.send_json(
                {
                    "data": [
                        {"id": "example/Model-Q4"},
                        {"id": "bad\nname"},
                        {"id": "example/Model-Q4"},
                    ]
                }
            )

        def do_POST(self):
            received.append((self.path, self.headers.get("Authorization")))
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_json(response("custom") if payload["model"] == "example/Model-Q4" else {})

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            root = f"http://127.0.0.1:{server.server_port}/v1"
            monkeypatch.setenv("OPENAI_API_KEY", "different-secret")
            monkeypatch.setattr("builtins.input", lambda _: "1")
            for name in ("lmstudio", "llama.cpp", "vllm", "jan.ai"):
                bot = chat.configure(name, None, root, interactive=True)
                assert bot.ask("Say OK") == "OK #7"
            monkeypatch.setenv("UMBRA_CUSTOM_BASE_URL", root)
            monkeypatch.setenv("UMBRA_CUSTOM_API_KEY", "test-secret")
            bot = chat.configure("custom", "example/Model-Q4", interactive=False)
            assert bot.ask("Say OK") == "OK #7"
        finally:
            server.shutdown()
            thread.join(timeout=3)
    assert received == [("/v1/models", None), ("/v1/chat/completions", None)] * 4 + [
        ("/v1/chat/completions", "Bearer test-secret")
    ]


def test_interactive_custom_destination_and_echo(monkeypatch, session):
    values = iter(["https://my-gateway.example/v1", "Org/Model:free"])
    monkeypatch.setattr("builtins.input", lambda _: next(values))
    monkeypatch.setattr(chat.getpass, "getpass", lambda _: "hidden-test-value")
    assert "my-gateway.example" in chat.connect(session, "custom")
    monkeypatch.setenv("UMBRA_CUSTOM_BASE_URL", "https://other.example/v1")
    mock = MagicMock(return_value={"choices": [{"message": {"content": "hidden-test-value"}}]})
    monkeypatch.setattr(chat_model, "request", mock)
    reply = chat.safe_reply(session, "Plan a workshop")
    assert "withheld" in reply and "hidden-test-value" not in reply
    assert not session.model.history
    assert mock.call_args.kwargs["base_url"] == "https://my-gateway.example/v1"


def test_error_does_not_retry_elsewhere(monkeypatch):
    mock = MagicMock()
    resp = mock.return_value.getresponse.return_value
    resp.status = 401
    resp.read.return_value = b'{"error":"leaked key"}'
    monkeypatch.setattr(chat_model.http.client, "HTTPSConnection", mock)
    bot = Assistant("openrouter", "org/name:free", key="demo-only")
    with pytest.raises(ModelError, match="OPENROUTER_API_KEY") as exc:
        bot.ask("Plan a meeting")
    assert "leaked key" not in str(exc.value) and not resp.read.called
    assert not bot.history and mock.call_count == 1
