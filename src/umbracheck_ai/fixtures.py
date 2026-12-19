"""Fictional event labels only. No network interaction."""

from typing import get_args

from .events import Case, Event, Kind, Source

CASES: tuple[Case, ...] = get_args(Case)
BASE = 1797584400  # 09:00 UTC
EXPECTED: dict[str, set[str]] = {
    "intrusion": {
        "cadence",
        "breadth",
        "parallel",
        "adapt",
        "edge",
        "spray",
        "stuffing",
        "reset",
        "velocity",
        "lateral",
        "lineage",
        "gateway",
        "canary",
        "return",
    },
    "scanner": {"cadence", "breadth"},
    "uptime": {"cadence"},
    "load": {"parallel"},
    "partner": set(),
    "denied": set(),
    "gap": set(),
    "unrelated": set(),
}


def generate(case: Case) -> list[Event]:
    if case not in CASES:
        raise ValueError("unknown case")
    rows: list[Event] = []

    def put(
        sec: int,
        k: Kind,
        s: Source = "web",
        target: str = "none",
        acct: str = "alex",
        asset: str = "portal",
        session: str = "s-one",
        parent: str = "none",
    ) -> None:
        rows.append(
            Event(
                eid=f"e{len(rows):03}",
                time=BASE + sec,
                kind=k,
                source=s,
                target=target,
                actor="origin",
                asset=asset,
                account=acct,
                session=session,
                parent=parent,
            )
        )

    if case in ("intrusion", "scanner", "uptime", "partner", "load"):
        times = {"partner": [0, 7, 21, 46], "load": [0, 0, 0, 0, 0, 0]}.get(
            case, [2 * i for i in range(8)]
        )
        for i, t in enumerate(times):
            put(t, "visit", "api", f"route-{i}" if case in ("intrusion", "scanner") else "health")
        if case != "intrusion":
            return rows
        for i in range(5):
            put(16, "visit", "web", f"area-{i}")
        put(18, "block", target="area-1")
        put(23, "visit", target="other")
        put(25, "alert", "api")
        for i in range(5):
            put(30 + i, "reset", "api", acct=f"person-{i}")
            put(45 + i, "failure", "idp", acct=f"person-{i}")
        put(52, "failure", "idp")
        put(55, "success", "idp")
        put(80, "grant", "idp")
        put(90, "remote", "idp", "node-b", asset="portal")
        put(100, "remote", "idp", "node-c", asset="node-b")
        put(115, "runtime", "process", "scanner-class", parent="mcp")
        put(119, "egress", "network", "model-gateway")
        put(124, "canary", "web")
    else:
        put(55, "success", "idp")
    put(300, "revoke", "idp")
    if case == "intrusion":
        put(480, "access", "web")
        put(510, "key", "idp")
        put(525, "account", "idp")
        put(531, "token", "idp")
        put(540, "alternate", "api")
    if case == "denied":
        put(480, "deny")
    if case == "unrelated":
        put(480, "deny", session="s-other")
    return rows
