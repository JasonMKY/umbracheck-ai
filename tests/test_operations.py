"""No external network, real user identifiers or credentials."""

import asyncio
import io
import json
import os
import sqlite3
import sys
from contextlib import closing

import httpx
import pytest
from mcp import Client, StdioServerParameters

from umbracheck_ai.cli import main
from umbracheck_ai.guard_http import LoginGuard
from umbracheck_ai.ledger import Ledger
from umbracheck_ai.operations import ops_server
from umbracheck_ai.telemetry import LIMIT, RESPONSE, alias, audit, lines

START = 1735000000
SRC = "192.0.2.19"
DST = "198.51.100.8"


def raw(**kwargs):
    return json.dumps(kwargs).encode()


def obs(k, n=0, source="idp", p=SRC):
    return raw(source=source, ts=START + n, peer=p, asset=DST, event=k, note="private-field")


def flow(n, port=443):
    return raw(
        **{"id.orig_h": SRC, "id.resp_h": DST, "id.resp_p": port, "ts": START + n, "proto": "tcp"}
    )


def eve(kind="alert"):
    return raw(
        event_type=kind,
        timestamp="2025-01-01T00:00:00.000000+0000",
        src_ip=SRC,
        dest_ip=DST,
        dest_port=443,
        proto="TCP",
        alert={"signature_id": 101, "signature": "private-field"},
    )


@pytest.fixture
def store(tmp_path):
    with closing(Ledger(tmp_path / "ops", writer=True)) as db:
        yield db


def test_sensor_and_pseudonyms(store, tmp_path):
    a = store.ingest(eve())["record"]
    assert a["rules"] == ["ids"] and a["signature"] == 101 and a["risk"] == 3
    assert store.ingest(eve()) == {"result": "duplicate"}
    b = store.ingest(eve("flow"))["record"]
    c = store.ingest(flow(1))["record"]
    assert b["asset"] == c["asset"] == a["asset"] and b["peer"] == c["peer"] == a["peer"]
    assert store.ingest(eve("dns"))["result"] == "ignored"
    assert alias(store.key, SRC) == alias(store.key, "::ffff:" + SRC)
    assert alias(b"different", SRC) != a["peer"]
    assert not set(a) & {"signature_text", "message", "command"}
    assert all(
        s.encode() not in (tmp_path / "ops/events.sqlite").read_bytes()
        for s in (SRC, DST, "private-field")
    )
    assert store.check()["records"] == 3


@pytest.mark.parametrize(
    "bad",
    [
        b"[]",
        b"not json",
        b'{"ts":1,"ts":2}',
        b"\xff",
        b"[" * 2000,
        b" " * 65537,
        obs("failure", p="bad"),
        obs("failure", p="::1%eth0"),
        obs("unknown"),
        flow(0, True),
        flow(0, 70000),
        obs("failure", 5000000000),
        raw(event_type="alert", alert=[]),
        raw(event_type="alert", alert={"signature_id": False}),
        raw(source="agent", event="run_command"),
        eve().replace(b"+0000", b""),
        obs("success").replace(str(START).encode(), b"NaN"),
    ],
)
def test_bad_record_isolated(store, bad):
    assert store.ingest(bad) == {"result": "invalid"}
    assert store.head()[0] == 0


def test_line_drain():
    assert list(lines(io.BytesIO(b"\n" + b"x" * (LIMIT * 2) + b"\nhello\r\nlast"))) == [
        b"",
        b"hello",
        b"last",
    ]


def test_control_and_anomaly(store):
    for i in range(31):
        store.ingest(flow(i), train=True)
    assert store.ingest(flow(40, 8000))["record"]["baseline"] == {}
    assert store.ingest(eve(), train=True)["result"] == "ignored"
    store.ingest(flow(31), train=True)
    assert not store.ingest(flow(41))["record"]["rules"]
    change = store.ingest(flow(42, 8080))["record"]
    assert change["rules"] == ["rare_service"] and change["baseline"]["seen"] == 0
    assert change["baseline"]["samples"] == 32
    assert store.summary()["training"] == 32
    assert store.ingest(flow(43, 8080))["record"]["baseline"]["seen"] == 0


def test_rules_and_false_positive_controls(store):
    for i in range(7):
        assert not store.ingest(flow(i, 6500 + i))["record"]["rules"]
    assert "fanout" in store.ingest(flow(7, 6600))["record"]["rules"]
    assert store.ingest(flow(100, 23))["record"]["rules"] == ["cleartext"]
    for i in range(5):
        a = store.ingest(obs("failure", i))["record"]
        assert bool(a["rules"]) == (i == 4)
    assert not store.ingest(obs("success", 6, p="192.0.2.1"))["record"]["rules"]
    assert not store.ingest(obs("success", 7, "guard"))["record"]["rules"]
    b = store.ingest(obs("success", 8))["record"]
    assert b["rules"] == ["success_after_failures"] and len(b["evidence"]) == 5
    assert store.ingest(obs("grant", 10))["record"]["rules"] == ["grant_after_login"]
    assert not store.ingest(obs("grant", 90))["record"]["rules"]
    s = store.ingest(obs("scanner_child", 50, "agent"))["record"]
    t = store.ingest(obs("unexpected_gateway", 52, "agent"))["record"]
    assert t["rules"] == ["unexpected_gateway", "agent_chain"] and t["evidence"] == [s["seq"]]
    assert "agent_chain" not in store.ingest(obs("scanner_child", 135, "agent"))["record"]["rules"]
    for src, kinds in [
        ("endpoint", ("new_admin", "new_listener", "guard_disabled", "malware_alert")),
        ("agent", ("policy_denial", "tool_change")),
        ("guard", ("limited", "denied", "capacity", "would_limit")),
    ]:
        for k in kinds:
            assert store.ingest(obs(k, 200, src))["record"]["rules"] == [k]
    assert {name for event in store.hunt(limit=100) for name in event["rules"]} == set(RESPONSE) - {
        "ids",
        "file_change",
        "siem_alert",
        "peer_indicator",
        "rare_service",
        "volume_outlier",
    }


def test_case_review_and_integrity(store):
    row = store.ingest(eve())["record"]
    assert store.hunt(peer=row["peer"], asset=row["asset"], minimum=3, rule="ids") == [row]
    assert store.hunt(before=1) == []
    assert store.hunt(after_time=row["ts"] + 1) == []
    store.triage(1, "investigating")
    assert store.case(1)["reviews"][0]["status"] == "investigating"
    assert store.case(1)["recommendations"]
    for args in ({"peer": "no"}, {"rule": "no"}, {"limit": 110}, {"before": -1}, {"minimum": 5}):
        with pytest.raises(ValueError):
            store.hunt(**args)
    with pytest.raises(ValueError):
        store.case(3)
    with pytest.raises(ValueError):
        store.triage(2, "resolved")
    with pytest.raises(ValueError):
        store.triage(1, "reboot")
    with pytest.raises(ValueError):
        store.check("wrong")
    buf = io.StringIO()
    assert store.check(store.head()[1], buf)["external_anchor_checked"]
    assert len(buf.getvalue().splitlines()) == 2
    store.db.execute("UPDATE records SET risk=0 WHERE seq=1")
    store.db.commit()
    with pytest.raises(ValueError):
        store.check()


def test_truncation_and_readonly(store, tmp_path):
    store.ingest(eve())
    with closing(Ledger(tmp_path / "ops")) as reader:
        assert reader.key == b""
        with pytest.raises(sqlite3.OperationalError):
            reader.db.execute("DELETE FROM records")
        with pytest.raises(PermissionError):
            reader.ingest(eve())
    store.db.execute("DELETE FROM records")
    store.db.commit()
    with pytest.raises(ValueError):
        store.check()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_state_permissions(tmp_path):
    tmp_path.chmod(0o755)
    with pytest.raises(PermissionError):
        Ledger(tmp_path, writer=True)
    tmp_path.chmod(0o700)
    other = tmp_path / "other"
    other.symlink_to(tmp_path)
    with pytest.raises(PermissionError):
        Ledger(other, writer=True)


def test_audit():
    cfg = raw(
        mcpServers={
            "private-field": {"url": "http://invalid.local", "scopes": ["read", "send"]},
            "example": {"command": "never-run", "env": {"TOKEN": "private-field"}},
        }
    )
    result = audit(cfg)
    assert "review-excessive-access" in result[0]["checks"]
    assert "verify-remote-auth" in result[0]["checks"]
    assert "private-field" not in str(result) and "never-run" not in str(result)
    with pytest.raises(ValueError):
        audit(raw(mcpServers=[]))


def test_ops_interface_and_stdio(store, tmp_path):
    store.ingest(eve())
    root = tmp_path / "ops"

    async def run():
        for server in (
            ops_server(root),
            StdioServerParameters(
                command=sys.executable,
                args=["-m", "umbracheck_ai.cli", "ops", "--state", str(root), "serve"],
            ),
        ):
            async with Client(server) as c:
                tools = (await c.list_tools()).tools
                assert len(tools) == 8 and all(t.annotations.read_only_hint for t in tools)
                for name, args in [
                    ("ask_analyst", {"question": "Why was it flagged?", "focus": 1}),
                    ("investigate_stages", {"seq": 1}),
                    ("incident_report", {"seq": 1}),
                    ("soc_overview", {}),
                    ("hunt_events", {"rule": "ids"}),
                    ("review_incident", {"seq": 1}),
                    ("hardening_review", {}),
                    ("detection_rules", {}),
                ]:
                    result = await c.call_tool(name, args)
                    assert not result.is_error and result.structured_content
                    assert "private-field" not in str(result)
                result = await c.get_prompt("draft_incident_report", {"seq": "1"})
                assert "Incident review #1" in str(result) and "private-field" not in str(result)
                assert (await c.call_tool("hunt_events", {"limit": 1000})).is_error
                assert (await c.call_tool("execute_response_action", {})).is_error

    asyncio.run(run())


def test_cli(tmp_path, monkeypatch, capsys):
    def cmd(*args):
        monkeypatch.setattr(
            sys, "argv", ["umbracheck-ai", "ops", "--state", str(tmp_path / "s"), *map(str, args)]
        )
        main()
        return [json.loads(x) for x in capsys.readouterr().out.splitlines()]

    src = tmp_path / "stream"
    src.write_bytes(eve())
    assert cmd("monitor", "--file", src)[0]["finding"]["signature"] == 101
    assert cmd("status")[0]["records"] == 1
    assert cmd("hunt", "--minimum", 3)[0][0]["risk"] == 3
    cmd("triage", 1, "resolved")
    assert cmd("case", 1)[0]["reviews"][0]["status"] == "resolved"
    assert cmd("verify")[0]["verified"]
    dest = tmp_path / "export"
    cmd("export", dest)
    with pytest.raises(SystemExit):
        cmd("export", dest)
    assert len(dest.read_text().splitlines()) == 2
    report = tmp_path / "report.md"
    assert cmd("report", 1, "--output", report)[0]["written"]
    original = report.read_bytes()
    assert b"Incident review #1" in original
    with pytest.raises(SystemExit, match="Output exists"):
        cmd("report", 1, "--output", report)
    assert report.read_bytes() == original
    if os.name == "posix":
        assert report.stat().st_mode & 0o077 == 0
        assert dest.stat().st_mode & 0o077 == 0
    src.write_bytes(raw(mcpServers={}))
    assert cmd("audit", src)[0]["servers"] == []
    src.write_bytes(flow(1))
    assert cmd("train", "--reviewed", "--file", src)[0]["summary"]["stored"] == 1
    src.write_bytes(b"not a record")
    with pytest.raises(SystemExit):
        cmd("monitor", "--file", src)


def test_guard_policy_and_expiry():
    now = [5.0]
    calls = []
    events = []

    async def app(scope, receive, send):
        calls.append(scope["path"])
        status = 200 if scope["query_string"] else 401
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    for options in (
        {"direct_peer": False},
        {"ttl": 0},
        {"threshold": 1},
        {"path": "/"},
        {"capacity": 0},
    ):
        base = {"direct_peer": True, "path": "/login", "asset": DST}
        with pytest.raises(ValueError):
            LoginGuard(app, **(base | options))

    async def run():
        def make(**kwargs):
            return LoginGuard(
                app,
                direct_peer=True,
                path="/login",
                asset=DST,
                threshold=3,
                ttl=20,
                exclude=("192.0.2.90/32",),
                window=10,
                clock=lambda: now[0],
                **kwargs,
            )

        async def post(g, peer=SRC, path="/login"):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=g, client=(peer, 1234)), base_url="http://local"
            ) as c:
                return (await c.post(path, headers={"X-Forwarded-For": "192.0.2.90"})).status_code

        g = make(on_event=events.append)
        assert [await post(g) for _ in range(4)] == [401] * 4
        assert any(e["event"] == "would_limit" for e in events)
        g = make(enforce=True, on_event=events.append)
        for _ in range(2):
            await post(g)
        assert await post(g, path="/login?ok") == 200
        assert [await post(g) for _ in range(3)] == [401] * 3
        n = len(calls)
        assert await post(g) == 429 and len(calls) == n
        assert await post(g, "::ffff:" + SRC) == 429
        assert await post(g, path="/else") == 401
        assert await post(g, "192.0.2.20") == 401
        assert [await post(g, "192.0.2.90") for _ in range(5)] == [401] * 5
        g.release(SRC)
        assert [await post(g) for _ in range(3)] == [401] * 3
        now[0] += 21
        assert await post(g) == 401

        def broken(event):
            raise RuntimeError

        g = make(enforce=True, on_event=broken, capacity=1)
        assert await post(g) == 401
        assert await post(g, "192.0.2.2") == 401
        assert g.sink_errors and g.bypassed

    asyncio.run(run())


def test_held_out_transfer_volume(store):
    def sample(n, sent, received):
        return raw(**json.loads(flow(n)), orig_bytes=sent, resp_bytes=received)

    for n in range(40):
        store.ingest(sample(n, 900 + n * 7, 1800 + n * 10), train=True)
    ordinary = store.ingest(sample(70, 1000, 2000))["record"]
    anomaly = store.ingest(sample(71, 5000000, 2000))["record"]
    assert ordinary["rules"] == []
    assert anomaly["rules"] == ["volume_outlier"] and anomaly["risk"] == 2
    assert len(anomaly["baseline"]["nearest"]) == 3
    assert anomaly["baseline"]["neighbors_trained"] == 40
    assert store.ingest(sample(77, -1, 0))["result"] == "invalid"
    other = raw(**json.loads(eve("flow")), flow={"bytes_toserver": 5000000, "bytes_toclient": 2000})
    assert "volume_outlier" not in store.ingest(other)["record"]["rules"]
