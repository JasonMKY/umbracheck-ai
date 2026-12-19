"""Single-case, in-memory telemetry. Free text is discarded at the boundary."""

import csv
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

import duckdb
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator

Id = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
Case = Literal["intrusion", "scanner", "uptime", "load", "partner", "denied", "gap", "unrelated"]
Kind = Literal[
    "visit",
    "block",
    "alert",
    "reset",
    "signup",
    "failure",
    "success",
    "grant",
    "remote",
    "runtime",
    "egress",
    "canary",
    "revoke",
    "access",
    "deny",
    "account",
    "key",
    "token",
    "alternate",
]
Source = Literal["web", "api", "idp", "process", "network"]
SOURCES: dict[str, set[str]] = {
    "web": {"visit", "block", "alert", "signup", "reset", "canary", "access", "deny"},
    "api": {"visit", "block", "alert", "signup", "reset", "canary", "access", "deny", "alternate"},
    "idp": {"failure", "success", "reset", "grant", "remote", "revoke", "account", "key", "token"},
    "process": {"runtime", "canary"},
    "network": {"egress", "remote", "alternate"},
}
MAX_ROWS = 2000


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    eid: Id
    time: int = Field(ge=1_600_000_000, le=2_500_000_000, strict=True)
    source: Source
    kind: Kind
    actor: Id
    asset: Id
    account: Id = "none"
    session: Id = "none"
    target: Id = "none"
    parent: Id = "none"
    label: Literal["synthetic"] = "synthetic"
    note: str = Field(default="", exclude=True, repr=False)

    @field_validator("note")
    @classmethod
    def discard(cls, v: str) -> str:
        if len(v) > 256 or any(ord(c) < 32 or not c.isprintable() for c in v):
            raise ValueError("invalid text")
        return ""

    @model_validator(mode="after")
    def aligned(self) -> "Event":
        if self.kind not in SOURCES[self.source]:
            raise ValueError("source mismatch")
        return self

    def public(self) -> dict[str, Any]:
        # Only a fixed vocabulary and time leave this boundary. Unknown IDs become local hashes.
        import hashlib

        def alias(v: str) -> str:
            return "none" if v == "none" else "x" + hashlib.sha256(v.encode()).hexdigest()[:12]

        return {
            "ref": alias(self.eid),
            "at": datetime.fromtimestamp(self.time, UTC).isoformat(),
            "source": self.source,
            "event": self.kind,
            "actor": alias(self.actor),
            "account": alias(self.account),
            "asset": alias(self.asset),
            "session": alias(self.session),
            "target": alias(self.target),
            "parent": alias(self.parent),
        }


def load(root: Path, filename: str) -> list[Event]:
    if filename not in {"events.csv", "events.ndjson"}:
        raise ValueError("unknown file")
    path = root / filename
    if root.is_symlink() or path.is_symlink() or not path.is_file():
        raise ValueError("unsafe path")
    with path.open("rb") as f:
        payload = f.read(2_000_001)
    if len(payload) > 2_000_000:
        raise ValueError("batch too large")
    lines = payload.decode("utf-8").split("\n")
    if len(lines) > MAX_ROWS + 2 or any(len(line) > 2048 or "\x00" in line for line in lines):
        raise ValueError("batch bounds")
    results = []
    if filename.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(payload.decode("utf-8")), strict=True)
        if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise ValueError("headers")
        for row in reader:
            if not str(row.get("time", "")).isdecimal():
                raise ValueError("time")
            results.append(Event.model_validate({**row, "time": int(row["time"])}))
    else:

        def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            if len(dict(pairs)) != len(pairs):
                raise ValueError("duplicate")
            return dict(pairs)

        for line in lines:
            if line.strip():
                results.append(Event.model_validate(json.loads(line, object_pairs_hook=unique)))
    if len(results) > MAX_ROWS:
        raise ValueError("row limit")
    return results


class Store:
    def __init__(self, events: list[Event]) -> None:
        if len(events) > MAX_ROWS:
            raise ValueError("row limit")
        items: dict[str, Event] = {}
        for e in events:
            if items.setdefault(e.eid, e) != e:
                raise ValueError("conflicting ID")
        self.db = duckdb.connect(
            ":memory:",
            config={"enable_external_access": "false", "threads": "1", "memory_limit": "64MB"},
        )
        self.db.execute(
            "CREATE TABLE events(id VARCHAR PRIMARY KEY, ts BIGINT, kind VARCHAR, actor VARCHAR, account VARCHAR, asset VARCHAR, session VARCHAR, body VARCHAR)"
        )
        if items:
            self.db.executemany(
                "INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                [
                    (
                        e.eid,
                        e.time,
                        e.kind,
                        e.actor,
                        e.account,
                        e.asset,
                        e.session,
                        e.model_dump_json(),
                    )
                    for e in items.values()
                ],
            )

    def search(
        self, kind: str | None = None, entity: str | None = None, limit: int = MAX_ROWS
    ) -> list[Event]:
        if not 1 <= limit <= MAX_ROWS:
            raise ValueError("invalid limit")
        if kind is not None:
            TypeAdapter(Kind).validate_python(kind)
        if entity is not None:
            TypeAdapter(Id).validate_python(entity)
        args = [kind, kind, entity, entity, entity, entity, entity, limit]
        rows = self.db.execute(
            """SELECT body FROM events WHERE (? IS NULL OR kind=?)
          AND (? IS NULL OR actor=? OR account=? OR asset=? OR session=?)
          ORDER BY ts,id LIMIT ?""",
            args,
        ).fetchall()
        return [Event.model_validate_json(row[0]) for row in rows]

    def close(self) -> None:
        self.db.close()


def ordered(events: list[Event]) -> list[Event]:
    store = Store(events)
    try:
        return store.search()
    finally:
        store.close()
