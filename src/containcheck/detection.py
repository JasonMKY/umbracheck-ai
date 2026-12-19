import json
from collections import defaultdict
from pathlib import Path
from statistics import mean, pstdev
from typing import Any

from .events import Case, Event, ordered
from .fixtures import CASES, EXPECTED, generate

DATA = Path(__file__).parent / "data"
CAT: dict[str, dict[str, str]] = {
    d["id"]: d for d in json.loads((DATA / "catalog.json").read_text())
}
FAMILIES = {
    "detect_tempo_anomalies": {"cadence", "parallel", "adapt"},
    "detect_recon_patterns": {"breadth", "canary", "adapt"},
    "detect_auth_abuse": {"spray", "reset", "stuffing", "velocity", "return"},
    "detect_exploit_attempts": {"edge"},
    "detect_lateral_movement": {"lateral"},
    "detect_agent_runtime_abuse": {"lineage", "gateway"},
}
PERSIST = {"key", "token", "account", "alternate"}


def linked(a: Event, b: Event) -> bool:
    return (
        a.account != "none"
        and a.session != "none"
        and (a.asset, a.account, a.session) == (b.asset, b.account, b.session)
    )


def verify(rows: list[Event]) -> dict[str, Any]:
    events = sorted(rows, key=lambda e: e.time)
    scopes = []
    for r in events:
        if r.kind != "revoke":
            continue
        after = [
            e for e in events if e.time > r.time and e.account == r.account and r.account != "none"
        ]
        seen = [e for e in after if e.kind in ("access", "deny") and linked(r, e)]
        risks = [e for e in after if e.kind in PERSIST]
        outcome = (
            "continued"
            if any(x.kind == "access" for x in seen)
            else "denied_for_observation"
            if seen
            else "insufficient_evidence"
        )
        scopes.append(
            {
                "receipt": r.public()["ref"],
                "outcome": outcome,
                "evidence": [e.public() for e in seen[:10]],
                "persistence": [e.public() for e in risks[:10]],
                "reopen": bool(risks or outcome == "continued"),
                "observations": len(seen),
                "persistence_count": len(risks),
            }
        )
    return {
        "outcome": scopes[0]["outcome"]
        if len(scopes) == 1
        else "review_individually"
        if scopes
        else "insufficient_evidence",
        "scopes": scopes[:10],
        "scope_count": len(scopes),
        "scope_limit": "Same account, application and session only. Review missing sources, sibling identities, re-entry and alternate paths. Never infer full eradication.",
    }


def detect(rows: list[Event]) -> list[dict[str, Any]]:
    """One representative finding per signal and actor. Exact positive joins only."""
    buckets: dict[str, list[Event]] = defaultdict(list)
    for e in sorted(rows, key=lambda x: (x.time, x.eid)):
        buckets[e.actor].append(e)
    output = []
    for group in buckets.values():
        got: set[str] = set()

        def hit(k: str, ev: list[Event], got: set[str] = got) -> None:
            if k in got:
                return
            got.add(k)
            c = CAT[k]
            output.append(
                {
                    "id": k,
                    "phase": c["phase"],
                    "attack_candidate": c["attack"],
                    "basis": c["logic"],
                    "confidence": "medium"
                    if k in ("velocity", "lateral", "return", "lineage")
                    else "low",
                    "benign": [c["alternative"], c["fp"]],
                    "would_change": c["validation"]
                    + ". Verify independent scope and source coverage.",
                    "evidence": [x.public()["ref"] for x in ev[-10:]],
                    "time": ev[-1].time,
                    "status": "hypothesis",
                }
            )

        for i, e in enumerate(group):
            prior = [f for f in group[:i] if e.time - f.time <= 120]
            if e.kind == "visit":
                v = [f for f in prior if f.kind == "visit" and e.time - f.time <= 30] + [e]
                same = [f for f in v if f.time == e.time]
                if len(same) >= 5:
                    hit("parallel", same)
                if len({f.target for f in v} - {"none"}) >= 6:
                    hit("breadth", v)
                gaps = [b.time - a.time for a, b in zip(v[-6:-1], v[-5:])]
                if len(v) >= 6 and min(gaps) > 0 and pstdev(gaps) / mean(gaps) < 0.12:
                    hit("cadence", v[-6:])
                for f in prior:
                    if (
                        f.kind == "block"
                        and f.asset == e.asset
                        and f.target != e.target
                        and "none" not in (f.target, e.target)
                        and 0 < e.time - f.time <= 30
                    ):
                        hit("adapt", [f, e])
            if e.kind in ("reset", "failure"):
                outcomes = [
                    f
                    for f in prior + [e]
                    if f.kind == e.kind and e.time - f.time <= 60 and f.account != "none"
                ]
                if len({f.account for f in outcomes}) >= (4 if e.kind == "reset" else 5):
                    hit("reset" if e.kind == "reset" else "spray", outcomes)
            if e.kind == "success":
                failures = [
                    f
                    for f in prior
                    if f.kind == "failure" and f.time < e.time and f.account != "none"
                ]
                if len({f.account for f in failures}) >= 3 and e.account in {
                    f.account for f in failures
                }:
                    hit("stuffing", failures + [e])
            if e.kind == "grant":
                for f in prior:
                    if f.kind == "success" and f.time < e.time and linked(f, e):
                        hit("velocity", [f, e])
            if e.kind == "remote":
                for f in prior:
                    if (
                        f.kind == "remote"
                        and f.time < e.time
                        and f.account == e.account != "none"
                        and f.target == e.asset
                        and len({f.asset, e.asset, e.target} - {"none"}) == 3
                    ):
                        hit("lateral", [f, e])
            if e.kind == "alert":
                hit("edge", [e])
            if e.kind == "canary":
                hit("canary", [e])
            if e.kind == "runtime" and e.parent in ("agent", "mcp") and e.target == "scanner-class":
                hit("lineage", [e])
            if e.kind == "egress" and e.asset != "approved-node" and e.target == "model-gateway":
                hit("gateway", [e])
            if e.kind in PERSIST:
                for f in rows:
                    if f.kind == "revoke" and f.time < e.time and f.account == e.account != "none":
                        hit("return", [f, e])
    return sorted(output, key=lambda x: x["time"])


def replay(case: Case) -> dict[str, Any]:
    rows = ordered(generate(case))
    hits = detect(rows)
    actual = {h["id"] for h in hits}
    return {
        "case": case,
        "label": "intrusion" if case == "intrusion" else "control",
        "expected": sorted(EXPECTED[case]),
        "observed": sorted(actual),
        "missing": sorted(EXPECTED[case] - actual),
        "extra": sorted(actual - EXPECTED[case]),
        "outcome": verify(rows)["outcome"],
    }


def evaluate() -> dict[str, Any]:
    tests = [replay(s) for s in CASES]
    return {
        "cases": tests,
        "matches": sum(not t["missing"] and not t["extra"] for t in tests),
        "caution": "Fixture agreement is not field accuracy. Benign activity can trigger signals.",
    }
