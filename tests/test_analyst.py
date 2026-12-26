"""Synthetic records, a disposable local file and loopback-only service checks."""

import asyncio
import importlib.util
import json
import socket
import struct
import sys
from contextlib import closing
from pathlib import Path

import pytest

from umbracheck_ai import endpoint, welcome
from umbracheck_ai.cli import main
from umbracheck_ai.indicators import Indicators
from umbracheck_ai.investigation import FAMILY, correlate, draft_prompt, investigate, markdown
from umbracheck_ai.ledger import Ledger
from umbracheck_ai.quarantine import PeerQuarantine
from umbracheck_ai.telemetry import RESPONSE, alias

REMOTE = "192.0.2.19"
LOCAL = "198.51.100.7"
TIME = "2025-01-01T12:00:00+00:00"
WAZUH = {
    "timestamp": TIME,
    "agent": {"ip": LOCAL},
    "data": {"srcip": REMOTE},
    "rule": {"level": 11, "id": "5710"},
    "full_log": "sensitive-data",
}
DEFENDER = {
    "Timestamp": TIME,
    "ActionType": "InboundConnectionAccepted",
    "RemoteIP": REMOTE,
    "LocalIP": LOCAL,
    "Protocol": "Tcp",
    "LocalPort": 23,
    "RemotePort": 44443,
    "InitiatingProcessCommandLine": "sensitive-data",
}
INDICATOR = {"ip": REMOTE, "reference": 73, "category": "abuse", "expires": "2099-05-01T00:00:00Z"}


def raw(obj):
    return json.dumps(obj).encode()


@pytest.fixture
def db(tmp_path):
    with closing(Ledger(tmp_path / "local", writer=True)) as store:
        yield store


def test_ingest_vendor_rows(db, tmp_path):
    p = tmp_path / "intel"
    p.write_bytes(raw(INDICATOR))
    feed = Indicators(p, db.key)
    w = db.ingest(raw(WAZUH), indicators=feed)["record"]
    d = db.ingest(raw(DEFENDER), indicators=feed)["record"]
    assert w["rules"] == ["siem_alert", "peer_indicator"] and w["signature"] == 5710
    assert d["rules"] == ["cleartext", "peer_indicator"] and d["port"] == 23
    assert w["peer"] == d["peer"] and w["asset"] == d["asset"] == alias(db.key, LOCAL)
    out = db.ingest(raw(dict(DEFENDER, ActionType="ConnectionSuccess")), indicators=feed)["record"]
    assert out["port"] == 44443 and out["rules"] == ["peer_indicator"]
    assert out["indicator"]["reference"] == 73
    report = draft_prompt(investigate(db, 1))
    assert "feed record 73" in report and "rule 5710" in report
    assert all(val not in report + str(db.hunt()) for val in (LOCAL, REMOTE, "sensitive-data"))
    assert db.check()["records"] == 3
    p.write_bytes(raw(dict(INDICATOR, expires="2020-01-01T00:00:00Z")))
    expired = Indicators(p, db.key)
    assert not db.ingest(raw(dict(DEFENDER, LocalPort=443)), indicators=expired)["record"]["rules"]
    assert not db.ingest(raw(dict(DEFENDER, LocalPort=443, RemoteIP=LOCAL)), indicators=feed)[
        "record"
    ]["rules"]


@pytest.mark.parametrize(
    "obj,expected",
    [
        (dict(WAZUH, rule={"id": "12", "level": 9}), "ignored"),
        (dict(WAZUH, rule={"id": "fail", "level": 12}), "invalid"),
        (dict(WAZUH, rule={"id": "12", "level": True}), "invalid"),
        (dict(DEFENDER, ActionType="Unknown"), "ignored"),
        (dict(DEFENDER, LocalPort=0), "invalid"),
        (dict(DEFENDER, RemoteIP="example.invalid"), "invalid"),
        ({**DEFENDER, **WAZUH}, "invalid"),
    ],
)
def test_vendor_controls(db, obj, expected):
    assert db.ingest(raw(obj)) == {"result": expected}


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not-json",
        raw(dict(INDICATOR, note="run this")),
        raw(dict(INDICATOR, category="invalid")),
        raw(dict(INDICATOR, reference=True)),
        raw(dict(INDICATOR, expires="2026-01-02")),
        raw(INDICATOR) + b"\n" + raw(INDICATOR),
    ],
)
def test_bad_feed(tmp_path, data):
    feed = tmp_path / "indicators"
    feed.write_bytes(data)
    with pytest.raises(ValueError):
        Indicators(feed, b"key")


def test_stages_and_triage(db):
    assert FAMILY.keys() == RESPONSE.keys()
    assert "#5, #6, #7" in welcome.sample(db)
    assert investigate(db, 7)["paths"][0]["evidence"] == [5, 6, 7]
    db.triage(6, "benign")
    case = investigate(db, 7)
    assert not case["paths"] and case["priority"] == 2
    assert "benign" in markdown(case)
    db.triage(6, "reopened")
    assert investigate(db, 7)["paths"]
    for n in (5, 6, 7):
        db.triage(n, "resolved")
    assert "No active findings" in markdown(investigate(db, 7))


def test_time_boundaries_and_focus(db):
    base = {"ts": 1740000000, "source": "agent", "peer": REMOTE, "asset": LOCAL}
    db.ingest(raw(dict(base, event="scanner_child")))
    db.ingest(raw(dict(base, event="unexpected_gateway", peer=LOCAL, ts=base["ts"] + 1)))
    assert not investigate(db, 1)["paths"]
    for n in range(1, 36):
        db.ingest(raw(dict(base, event="unexpected_gateway", ts=base["ts"] + n)))
    case = investigate(db, 1)
    assert case["truncated"] and case["paths"][0]["evidence"] == [1, 3]
    assert len(case["timeline"]) == 32 and "nearest 32" in markdown(case)
    a, b = case["timeline"][:2]
    for offset in (0, 301):
        assert not correlate([a, dict(b, ts=a["ts"] + offset)])
    assert correlate([a, dict(b, ts=a["ts"] + 300)])
    assert not correlate(
        [dict(a, rules=["auth_burst"]), dict(b, rules=["success_after_failures"], source="guard")]
    )
    with pytest.raises(ValueError):
        investigate(db, 200)


def test_windows_parser():
    for v6, size, offset in ((False, 24, 8), (True, 56, 20)):
        assert endpoint.windows_table(b"\x00" * 4, v6) == set()
        for length in range(4):
            with pytest.raises(ValueError, match="short table"):
                endpoint.windows_table(b"\x00" * length, v6)
        data = bytearray(4 + size)
        struct.pack_into("<I", data, 0, 1)
        struct.pack_into("!H", data, 4 + offset, 443)
        assert {port for _, port in endpoint.windows_table(data, v6)} == {443}
        with pytest.raises(ValueError):
            endpoint.windows_table(data[:-1], v6)


@pytest.mark.skipif(
    not (sys.platform.startswith("linux") or sys.platform == "win32"), reason="native socket table"
)
def test_listener(db, monkeypatch):
    monkeypatch.setattr(endpoint.time, "sleep", lambda _: None)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        stream = endpoint.watch(db, LOCAL, 1, polls=2)
        assert "watching" in next(stream)
        sock.listen()
        events = list(stream)
        matches = [e["finding"] for e in events if e.get("finding", {}).get("port") == port]
        assert len(matches) == 1 and matches[0]["rules"] == ["new_listener"]
        assert events[-1]["polls"] == 2


def test_file_watch(db, tmp_path, monkeypatch):
    monkeypatch.setattr(endpoint.time, "sleep", lambda _: None)
    p = tmp_path / "sensitive-file"
    with pytest.raises(ValueError):
        next(endpoint.watch(db, LOCAL, 1, p, True))
    p.write_text("secret")
    stream = endpoint.watch(db, LOCAL, 1, p, True, 3)
    assert next(stream)["file"]
    p.write_text("replacement")
    assert next(stream)["finding"]["rules"] == ["file_change"]
    p.unlink()
    assert next(stream)["finding"]["rules"] == ["file_change"]
    assert list(stream) == [{"polls": 3, "listeners": 0, "file_present": False}]
    assert db.check()["records"] == 2
    assert all(s not in str(db.hunt()) for s in ("sensitive-file", "secret", "replacement"))
    with pytest.raises(ValueError):
        next(endpoint.watch(db, LOCAL, 0))


def test_policy_limits():
    now = [10.0]
    with pytest.raises(ValueError):
        PeerQuarantine(eligible=(REMOTE,))
    with pytest.raises(ValueError):
        PeerQuarantine(eligible=("0.0.0.0",), direct_peer=True)
    gate = PeerQuarantine(
        eligible=(REMOTE, LOCAL),
        protected=("198.51.100.0/24",),
        direct_peer=True,
        enforce=True,
        max_seconds=10,
        clock=lambda: now[0],
    )
    for peer, n, approved in (
        (LOCAL, 5, True),
        ("192.0.2.8", 5, True),
        (REMOTE, 5, False),
        (REMOTE, 11, True),
        (REMOTE, True, True),
    ):
        with pytest.raises(PermissionError):
            gate.hold(peer, n, approved=approved)
    assert gate.hold(REMOTE, 5, approved=True)["enforced"]
    with pytest.raises(ValueError):
        gate.hold(REMOTE, 10, approved=True)
    assert gate.remaining("::ffff:" + REMOTE) == 5
    now[0] += 5
    assert gate.remaining(REMOTE) == 0
    gate.hold(REMOTE, 10, approved=True)
    gate.release(REMOTE)
    assert not gate.remaining(REMOTE)


def test_loopback_service():
    path = Path(__file__).parents[1] / "examples" / "quarantine.py"
    spec = importlib.util.spec_from_file_location("test_service", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for enforce in (False, True):
        asyncio.run(module.exercise(enforce))


def test_guided_console(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["umbracheck-ai", "start", "--demo"])
    main()
    assert "temporary workspace has been removed" in capsys.readouterr().out
    f = tmp_path / "events"
    f.write_bytes(raw(WAZUH))
    config = tmp_path / "config"
    config.write_bytes(raw({"mcpServers": {"demo": {"command": "never-run"}}}))
    answers = iter(["", "2", str(f), "2", str(tmp_path), "3", str(config), "4", "9", "0"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    welcome.menu()
    text = capsys.readouterr().out
    assert "Stored 1" in text and "server commands" in text and "never-run" not in text
    assert "Cannot review" in text and "ops report" in text


def test_cli_paths(tmp_path, monkeypatch, capsys):
    def run(*args):
        monkeypatch.setattr(
            sys, "argv", ["umbracheck-ai", "ops", "--state", str(tmp_path / "s"), *map(str, args)]
        )
        main()
        return capsys.readouterr().out

    with pytest.raises(SystemExit, match="No workspace"):
        run("report")
    feed = tmp_path / "feed"
    p = tmp_path / "records"
    p.write_bytes(raw(WAZUH))
    with pytest.raises(SystemExit, match="Cannot load"):
        run("monitor", "--file", p, "--indicators", feed)
    feed.write_bytes(raw(INDICATOR))
    log = run("monitor", "--file", p, "--indicators", feed, "--investigate")
    assert json.loads(log.splitlines()[0])["investigation"]["focus"] == 1
    assert json.loads(run("investigate", 1))["hardening"]
    assert "feed record 73" in run("report")
    out = tmp_path / "case.md"
    assert json.loads(run("report", 1, "--output", out))["written"]
    with pytest.raises(SystemExit, match="Output exists"):
        run("report", 1, "--output", out)
    monkeypatch.setattr(endpoint.time, "sleep", lambda _: None)
    assert '"polls": 1' in run("endpoint", "--watch", p, "--file-only", "--polls", 1)


def test_cross_source_sequences_and_models(db):
    def flow(n, size):
        return raw(
            {
                "id.orig_h": REMOTE,
                "id.resp_h": LOCAL,
                "ts": 1735732800 + n,
                "proto": "tcp",
                "id.resp_p": 443,
                "orig_bytes": size,
                "resp_bytes": 128,
            }
        )

    for n in range(-32, 0):
        db.ingest(flow(n, 320 + n), train=True)
    db.ingest(raw(WAZUH))
    assert db.ingest(flow(1, 300))["record"]["risk"] == 0
    assert db.ingest(flow(2, 1_000_000))["record"]["rules"] == ["volume_outlier"]
    case = investigate(db, 35)
    assert case["paths"][0]["evidence"] == [33, 35]
    assert "third-neighbor distance" in markdown(case)
    base = {"source": "endpoint", "peer": REMOTE, "asset": LOCAL}
    db.ingest(raw(dict(base, event="guard_disabled", ts=1735732803)))
    db.ingest(raw(dict(base, event="malware_alert", ts=1735732804)))
    other = investigate(db, 37)
    assert other["paths"][0]["evidence"] == [36, 37]
    assert other["hardening"][0]["area"] == "endpoint"


def test_dashboard_and_documentation():
    repo = Path(__file__).parents[1]
    assert welcome.BANNER in (repo / "README.md").read_text(encoding="utf8")
    assert max(map(len, welcome.BANNER.splitlines())) < 80
