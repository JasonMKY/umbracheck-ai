"""Local simulator only. The Ed25519 key is held by the human CLI."""

import hashlib
import json
import os
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .detection import DATA
from .events import Case
from .fixtures import CASES

Action = Literal["block", "notify", "isolate", "destroy", "review"]
Asset = Literal["portal", "node-b", "node-c", "critical"]


def canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def policy() -> dict[str, Any]:
    value: dict[str, Any] = yaml.safe_load((DATA / "policy.yaml").read_bytes())
    return value


def need(ok: bool) -> None:
    if not ok:
        raise PermissionError("denied")


def safe(root: Path, name: str) -> Path:
    need(
        root.is_absolute()
        and root.resolve() == root
        and root.is_dir()
        and not (root.stat().st_mode & 0o022)
    )
    p = root / name
    need(not p.is_symlink() and p.parent == root)
    return p


def setup(root: Path, keys: Path) -> str:
    need(root.resolve() != keys.resolve() and root.resolve() not in keys.resolve().parents)
    for p in [root, keys]:
        p.mkdir(mode=0o700, exist_ok=True, parents=True)
    secret = Ed25519PrivateKey.generate()
    pub = secret.public_key().public_bytes_raw()
    pin = digest(pub)
    reg = {
        "tenant": "lab",
        "cases": ["intrusion"],
        "allow": ["portal", "node-b"],
        "expires": int(time.time()) + 86400,
        "policy": digest(canonical(policy())),
        "registry": secrets.token_hex(16),
        "authorized_tests": ["scanner"],
    }
    for folder, name, data in [
        (keys, "approver.key", secret.private_bytes_raw()),
        (root, "anchor.pub", pub),
        (root, "scope.json", canonical(reg)),
        (root, "scope.sig", secret.sign(canonical(reg))),
    ]:
        with safe(folder, name).open("xb") as f:
            os.chmod(f.name, 0o600)
            f.write(data)
    return pin


def plan(case: Case, action: Action, asset: Asset) -> dict[str, Any]:
    cfg = policy()
    tier = cfg["tiers"][action]
    need(
        case in CASES
        and asset in cfg["allow"]
        and asset not in cfg["deny"]
        and tier in (1, 2)
        and cfg["max_assets"] == 1
        and ((action in ("block", "notify") and tier == 1) or (action == "isolate" and tier == 2))
    )
    return {
        "case": case,
        "asset": asset,
        "action": action,
        "tier": tier,
        "blast_radius": 1,
        "human_required": True,
        "simulation_only": True,
        "rollback": "Remove this request from the lab projection. No external effects.",
    }


class Guard:
    def __init__(self, root: Path, pin: str):
        self.root = root
        self.pin = pin

    def scope(self) -> tuple[dict[str, Any], Ed25519PublicKey]:
        def content(name: str) -> bytes:
            p = safe(self.root, name)
            need(p.is_file() and p.stat().st_size <= 4096)
            return p.read_bytes()

        raw = content("anchor.pub")
        need(secrets.compare_digest(self.pin, digest(raw)))
        pub = Ed25519PublicKey.from_public_bytes(raw)
        data = content("scope.json")
        try:
            pub.verify(content("scope.sig"), data)
        except InvalidSignature:
            raise PermissionError("scope") from None
        cfg: dict[str, Any] = json.loads(data)
        need(
            cfg["tenant"] == "lab"
            and cfg["expires"] > time.time()
            and cfg["policy"] == digest(canonical(policy()))
        )
        return cfg, pub

    def authorize(self, p: dict[str, Any]) -> str:
        s, _ = self.scope()
        need(
            p["case"] in s["cases"]
            and p["case"] not in s["authorized_tests"]
            and p["asset"] in s["allow"]
        )
        need(p == plan(p["case"], p["action"], p["asset"]))
        return digest(canonical(s))

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        path = safe(self.root, "lab.sqlite")
        for suffix in ["-journal", "-wal", "-shm"]:
            safe(self.root, "lab.sqlite" + suffix)
        db = sqlite3.connect(path, timeout=2, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS ledger(seq INTEGER PRIMARY KEY,body TEXT,link TEXT)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS head(id INTEGER PRIMARY KEY,link TEXT)")
            self.records(db)
            yield db
            db.commit()
        finally:
            db.close()

    def records(self, db: sqlite3.Connection) -> list[dict[str, Any]]:
        prev = "0" * 64
        logs: list[dict[str, Any]] = []
        for seq, raw, link in db.execute("SELECT seq,body,link FROM ledger ORDER BY seq"):
            need(seq == len(logs) + 1 and link == digest(prev.encode() + raw.encode()))
            prev = link
            logs.append(json.loads(raw))
        head = db.execute("SELECT link FROM head WHERE id=1").fetchone()
        need((head is None and not logs) or (head is not None and head[0] == prev))
        return logs

    def append(self, db: sqlite3.Connection, entry: dict[str, Any]) -> None:
        head = db.execute("SELECT link FROM head WHERE id=1").fetchone()
        raw = canonical({**entry, "at": int(time.time())}).decode()
        new = digest(((head[0] if head else "0" * 64) + raw).encode())
        db.execute("INSERT INTO ledger(body,link) VALUES (?,?)", (raw, new))
        db.execute("INSERT OR REPLACE INTO head VALUES(1,?)", (new,))

    def request(self, p: dict[str, Any]) -> dict[str, Any]:
        scope = self.authorize(p)
        rid = secrets.token_hex(16)
        with self.transaction() as db:
            self.append(db, {"request": rid, "op": "request", "plan": p, "scope": scope})
        return {"id": rid, "state": "pending", "preview": p}

    def history(self, db: sqlite3.Connection, rid: str) -> list[dict[str, Any]]:
        history = [r for r in self.records(db) if r["request"] == rid]
        need(bool(history) and history[0]["op"] == "request")
        need(self.authorize(history[0]["plan"]) == history[0]["scope"])
        return history

    def review(self, rid: str) -> dict[str, Any]:
        with self.transaction() as db:
            return self.history(db, rid)[0]["plan"]  # type: ignore[no-any-return]

    def approve(self, rid: str, keys: Path, expected: dict[str, Any]) -> None:
        secret = Ed25519PrivateKey.from_private_bytes(safe(keys, "approver.key").read_bytes())
        need(digest(secret.public_key().public_bytes_raw()) == self.pin)
        with self.transaction() as db:
            h = self.history(db, rid)
            need(h[0]["plan"] == expected and h[-1]["op"] in ("request", "approve"))
            now = int(time.time())
            ticket = {
                "bound": digest(canonical(h[0])),
                "expires": now + min(120, int(policy()["ttl"])),
                "nonce": secrets.token_hex(16),
            }
            self.append(
                db,
                {
                    "request": rid,
                    "op": "approve",
                    "ticket": ticket,
                    "proof": secret.sign(canonical(ticket)).hex(),
                },
            )

    def apply(self, rid: str, dry_run: bool = True, undo: bool = False) -> dict[str, Any]:
        with self.transaction() as db:
            h = self.history(db, rid)
            last = h[-1]
            p = h[0]["plan"]
            if dry_run:
                return {"preview": p, "dry_run": True, "undo": undo, "changed": False}
            if undo:
                need(last["op"] == "apply")
            else:
                need(last["op"] == "approve")
                t = last["ticket"]
                _, pub = self.scope()
                try:
                    pub.verify(bytes.fromhex(last["proof"]), canonical(t))
                except InvalidSignature:
                    raise PermissionError("approval") from None
                need(
                    t["bound"] == digest(canonical(h[0]))
                    and last["at"] <= time.time() < t["expires"] <= last["at"] + 120
                )
            if p["action"] == "notify" and not undo:
                webhook("lab://review", {"event": "review", "asset": p["asset"]}, dry_run=False)
            self.append(db, {"request": rid, "op": "undo" if undo else "apply", "plan": p})
            return {
                "simulation": True,
                "changed": True,
                "undo": undo,
                "external_changes": 0,
                "adapter": p["action"],
            }

    def projection(self) -> dict[str, Any]:
        self.scope()
        active = {}
        with self.transaction() as db:
            for r in self.records(db):
                if r["op"] == "apply":
                    active[r["request"]] = r["plan"]
                if r["op"] == "undo":
                    active.pop(r["request"], None)
        return {
            "synthetic": True,
            "blocklist": sorted({p["asset"] for p in active.values() if p["action"] == "block"}),
            "isolation": [p["asset"] for p in active.values() if p["action"] == "isolate"],
            "webhooks": [
                {"event": "review", "asset": p["asset"]}
                for p in active.values()
                if p["action"] == "notify"
            ],
        }

    def export(self) -> None:
        doc = self.projection()
        for name, data in [
            ("blocklist.lab.json", doc["blocklist"]),
            ("webhook.lab.json", doc["webhooks"]),
        ]:
            temp = safe(self.root, name + ".new")
            with temp.open("xb") as f:
                f.write(canonical({"lab_only": True, "items": data}))
            temp.replace(safe(self.root, name))


def webhook(receiver: str, payload: dict[str, Any], *, dry_run: bool = True) -> dict[str, Any]:
    """Only an in-process sink. Even a public HTTP destination is refused."""
    need(
        receiver == "lab://review"
        and set(payload) == {"asset", "event"}
        and payload["event"] == "review"
        and payload["asset"] in ("portal", "node-b")
    )
    return {"dry_run": dry_run, "external_changes": 0, "accepted": not dry_run}
