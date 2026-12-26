"""Local, append-only review ledger. Only normalized fields enter the database."""

import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import stat
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .indicators import Indicators
from .telemetry import RESPONSE, Observation, decode

ZERO = "0" * 64
SCHEMA = """
CREATE TABLE IF NOT EXISTS records(
seq INTEGER PRIMARY KEY,ts REAL NOT NULL,peer TEXT NOT NULL,asset TEXT NOT NULL,
kind TEXT NOT NULL,source TEXT NOT NULL,port INTEGER NOT NULL,proto TEXT NOT NULL,
risk INTEGER NOT NULL,raw_hash TEXT UNIQUE,body TEXT NOT NULL,digest TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS actor ON records(peer,asset,ts);
CREATE INDEX IF NOT EXISTS service ON records(kind,asset,proto,port);
CREATE INDEX IF NOT EXISTS history ON records(kind,asset,proto,seq);
CREATE INDEX IF NOT EXISTS review_actor ON records(peer,asset,seq)
WHERE kind='review';
CREATE INDEX IF NOT EXISTS priority ON records(risk,seq);
CREATE TABLE IF NOT EXISTS head(id INTEGER PRIMARY KEY CHECK(id=1),n INTEGER,tag TEXT);
INSERT OR IGNORE INTO head VALUES(1,0,printf('%064d',0));
"""


def encode(d: dict[str, Any]) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), allow_nan=False)


def link(previous: str, body: str) -> str:
    return hashlib.sha256((previous + "\n" + body).encode()).hexdigest()


def secure(path: Path) -> None:
    s = path.lstat()
    if stat.S_ISLNK(s.st_mode) or (
        os.name == "posix" and (s.st_uid != os.getuid() or s.st_mode & 0o077)
    ):
        raise PermissionError("state must be private")


class Ledger:
    def __init__(self, root: Path, *, writer: bool = False):
        self.writer = writer
        if writer:
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
        secure(root)
        self.key = b""
        path = root / "events.sqlite"
        key = root / "alias.key"
        if writer:
            if not path.exists() and not key.exists():
                with key.open("xb") as out:
                    out.write(secrets.token_bytes(32))
                key.chmod(0o600)
            secure(key)
            self.key = key.read_bytes()
            if len(self.key) != 32:
                raise ValueError("invalid alias key")
            if not path.exists():
                path.touch(mode=0o600, exist_ok=False)
        secure(path)
        if not path.is_file():
            raise ValueError("not a ledger")
        mode = "rw" if writer else "ro"
        self.db = sqlite3.connect(
            path.absolute().as_uri() + "?mode=" + mode,
            uri=True,
            timeout=3,
            isolation_level="IMMEDIATE",
        )
        self.db.execute("PRAGMA trusted_schema=OFF")
        if writer:
            self.db.executescript(SCHEMA)
        else:
            self.db.execute("PRAGMA query_only=ON")
        self.db.row_factory = sqlite3.Row

    def close(self) -> None:
        self.db.close()

    def head(self) -> tuple[int, str]:
        row = self.db.execute("SELECT n,tag FROM head WHERE id=1").fetchone()
        return row[0], row[1]

    def append(self, data: dict[str, Any]) -> dict[str, Any]:
        n, prev = self.head()
        row = {**data, "seq": n + 1, "received": time.time(), "previous": prev}
        body = encode(row)
        digest = link(prev, body)
        self.db.execute(
            "INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                n + 1,
                row["ts"],
                row["peer"],
                row["asset"],
                row["kind"],
                row["source"],
                row["port"],
                row["proto"],
                row["risk"],
                row.get("raw_hash"),
                body,
                digest,
            ),
        )
        self.db.execute("UPDATE head SET n=?,tag=? WHERE id=1", (n + 1, digest))
        return {**row, "digest": digest}

    def distance(self, e: Observation) -> dict[str, Any]:
        """Three-nearest-neighbor novelty on log-scaled directional byte counts."""
        if e.volumes is None:
            return {}
        rows = self.db.execute(
            """SELECT seq,json_extract(body,'$.volumes') FROM records
            WHERE kind='training' AND asset=? AND proto=? AND port=? AND source=?
            AND json_type(body,'$.volumes')='array' ORDER BY seq DESC LIMIT 128""",
            (e.asset, e.proto, e.port, e.source),
        )

        def features(pair: tuple[int, int]) -> tuple[float, float]:
            return math.log2(1 + pair[0]), math.log2(1 + pair[1])

        point = features(e.volumes)
        neighbors = sorted((math.dist(point, features(json.loads(r[1]))), r[0]) for r in rows)
        if len(neighbors) < 32:
            return {}
        return {
            "third_distance": round(neighbors[2][0], 4),
            "nearest": [r[1] for r in neighbors[:3]],
            "neighbors_trained": len(neighbors),
        }

    def assess(self, e: Observation) -> dict[str, Any]:
        hits = []
        refs: list[int] = []
        model: dict[str, Any] = {}
        if e.kind == "alert":
            hits.append("ids")
        if e.kind in RESPONSE:
            hits.append(e.kind)
        rows = self.db.execute(
            """SELECT seq,kind,port,source,proto FROM records
            WHERE peer=? AND asset=? AND ts BETWEEN ? AND ? AND kind NOT IN ('training','review')
            ORDER BY ts DESC,seq DESC LIMIT 128""",
            (e.peer, e.asset, e.ts - 60, e.ts),
        ).fetchall()

        def match(rule: str, evidence: list[sqlite3.Row]) -> None:
            hits.append(rule)
            refs.extend(r["seq"] for r in evidence[:12])

        if e.kind in ("failure", "success"):
            recent = []
            for r in rows:
                if r["source"] != e.source:
                    continue
                if r["kind"] == "success":
                    break
                if r["kind"] == "failure":
                    recent.append(r)
            if e.kind == "failure" and len(recent) == 4:
                match("auth_burst", recent)
            if e.kind == "success" and len(recent) >= 5:
                match("success_after_failures", recent)
        if e.kind == "grant" and (
            related := [r for r in rows if r["kind"] == "success" and r["source"] == "idp"]
        ):
            match("grant_after_login", related)
        if e.kind in {"scanner_child", "unexpected_gateway"}:
            paired = [
                r for r in rows if r["kind"] in {"scanner_child", "unexpected_gateway"} - {e.kind}
            ]
            if paired:
                match("agent_chain", paired)
        if e.kind == "flow" and e.proto in {"tcp", "udp"} and e.port:
            ports = {
                r["port"]: r
                for r in rows
                if r["kind"] == "flow" and r["port"] and r["proto"] == e.proto
            }
            if len(ports) == 7 and e.port not in ports:
                match("fanout", list(ports.values()))
            if e.port in (21, 23):
                hits.append("cleartext")
            total, distinct, seen = self.db.execute(
                """SELECT count(*),count(DISTINCT port),
                coalesce(sum(port=?),0) FROM (SELECT port FROM records
                WHERE kind='training' AND asset=? AND proto=? ORDER BY seq DESC LIMIT 4096)""",
                (e.port, e.asset, e.proto),
            ).fetchone()
            if total >= 32:
                bits = round(-math.log2((seen + 1) / (total + distinct + 1)), 3)
                model = {
                    "samples": total,
                    "seen": seen,
                    "services": distinct,
                    "surprise_bits": bits,
                }
                if bits >= 5:
                    hits.append("rare_service")
            model.update(self.distance(e))
            if model.get("third_distance", 0) >= 4:
                hits.append("volume_outlier")
        return {
            "rules": hits,
            "risk": max((RESPONSE[h][0] for h in hits), default=0),
            "evidence": sorted(set(refs)),
            "baseline": model,
        }

    def ingest(
        self, line: bytes, *, train: bool = False, indicators: Indicators | None = None
    ) -> dict[str, Any]:
        if not self.writer:
            raise PermissionError
        try:
            e = decode(line, self.key)
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError, OSError):
            return {"result": "invalid"}
        if e is None:
            return {"result": "ignored"}
        return self.store(e, train=train, indicators=indicators)

    def store(
        self, e: Observation, *, train: bool = False, indicators: Indicators | None = None
    ) -> dict[str, Any]:
        if not self.writer:
            raise PermissionError
        if train and (e.kind != "flow" or not e.port or e.proto not in ("udp", "tcp")):
            return {"result": "ignored"}
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.db.execute("SELECT 1 FROM records WHERE raw_hash=?", (e.raw_hash,)).fetchone():
                return {"result": "duplicate"}
            if train:
                event = self.append({**asdict(e), "kind": "training", "risk": 0, "rules": []})
            else:
                data = {**asdict(e), **self.assess(e)}
                if indicators and (hit := indicators.match(e)):
                    data["indicator"] = hit
                    data["rules"].append("peer_indicator")
                    data["risk"] = max(data["risk"], RESPONSE["peer_indicator"][0])
                event = self.append(data)
            return {"result": "stored", "record": event}

    def triage(self, seq: int, status: str) -> dict[str, Any]:
        if not self.writer or status not in ("investigating", "benign", "resolved", "reopened"):
            raise ValueError("invalid review")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            r = self.db.execute(
                "SELECT peer,asset FROM records WHERE seq=? AND risk>0", (seq,)
            ).fetchone()
            if r is None:
                raise ValueError("unknown finding")
            return self.append(
                {
                    "ts": time.time(),
                    "source": "analyst",
                    "peer": r[0],
                    "asset": r[1],
                    "kind": "review",
                    "port": 0,
                    "proto": "other",
                    "risk": 0,
                    "rules": [],
                    "ref": seq,
                    "status": status,
                }
            )

    def hunt(
        self,
        peer: str = "",
        asset: str = "",
        rule: str = "",
        minimum: int = 0,
        limit: int = 25,
        before: int = 0,
        after_time: float = 0.0,
    ) -> list[dict[str, Any]]:
        if (
            not 1 <= limit <= 100
            or not 0 <= minimum <= 3
            or not 0 <= before < 2**63
            or not math.isfinite(after_time)
            or after_time < 0
            or (rule and rule not in RESPONSE)
            or any(x and not re.fullmatch("[0-9a-f]{24}", x) for x in [peer, asset])
        ):
            raise ValueError("bad filter")
        sql = """SELECT body,digest FROM records WHERE risk>=? AND ts>=?
            AND (?='' OR peer=?) AND (?='' OR asset=?) AND (?=0 OR seq<?)
            AND (?='' OR EXISTS (SELECT 1 FROM json_each(records.body,'$.rules') WHERE value=?))
            ORDER BY seq DESC LIMIT ?"""
        values = (minimum, after_time, peer, peer, asset, asset, before, before, rule, rule, limit)
        return [dict(json.loads(r[0]), digest=r[1]) for r in self.db.execute(sql, values)]

    def summary(self) -> dict[str, Any]:
        n, tag = self.head()
        counts = dict(self.db.execute("SELECT source,count(*) FROM records GROUP BY source"))
        risk = dict(self.db.execute("SELECT risk,count(*) FROM records WHERE risk>0 GROUP BY risk"))
        return {
            "records": n,
            "head": tag,
            "by_source": counts,
            "by_priority": risk,
            "training": self.db.execute(
                "SELECT count(*) FROM records WHERE kind='training'"
            ).fetchone()[0],
            "last_received": self.db.execute(
                "SELECT json_extract(body,'$.received') FROM records ORDER BY seq DESC LIMIT 1"
            ).fetchone()[0]
            if n
            else None,
        }

    def case(self, seq: int) -> dict[str, Any]:
        if not 1 <= seq < 2**63:
            raise ValueError("invalid id")
        row = self.db.execute(
            "SELECT body,digest FROM records WHERE seq=? AND risk>0", (seq,)
        ).fetchone()
        if not row:
            raise ValueError("unknown finding")
        d = json.loads(row[0])
        timeline = self.db.execute(
            """SELECT body FROM records WHERE peer=? AND asset=?
            AND kind!='training' AND ts BETWEEN ? AND ?
            ORDER BY (seq=?) DESC,abs(ts-?),seq LIMIT 32""",
            (d["peer"], d["asset"], d["ts"] - 300, d["ts"] + 300, seq, d["ts"]),
        )
        reviews = self.db.execute(
            """SELECT body FROM records WHERE kind='review' AND peer=? AND asset=?
            AND json_extract(body,'$.ref')=? ORDER BY seq DESC LIMIT 10""",
            (d["peer"], d["asset"], seq),
        )
        return {
            "finding": {**d, "digest": row[1]},
            "timeline": sorted(
                [json.loads(r[0]) for r in timeline], key=lambda v: (v["ts"], v["seq"])
            ),
            "reviews": [json.loads(r[0]) for r in reviews],
            "recommendations": [RESPONSE[k][1] for k in d["rules"]],
            "limits": "Same peer and asset only. Correlation does not establish identity or intent.",
        }

    def check(self, expected: str = "", export: Any = None) -> dict[str, Any]:
        n, prev = 0, ZERO
        with self.db:
            self.db.execute("BEGIN")
            for row in self.db.execute("SELECT * FROM records ORDER BY seq"):
                n += 1
                d = json.loads(row["body"])
                if (
                    d["seq"] != n
                    or d["previous"] != prev
                    or any(d.get(k) != row[k] for k in dict(row) if k not in {"body", "digest"})
                    or link(prev, row["body"]) != row["digest"]
                ):
                    raise ValueError("ledger integrity failure")
                prev = row["digest"]
                if export is not None:
                    print(encode({**d, "digest": prev}), file=export)
            if self.head() != (n, prev) or (expected and expected != prev):
                raise ValueError("head mismatch")
            return {
                "verified": True,
                "records": n,
                "head": prev,
                "external_anchor_checked": bool(expected),
            }
