"""Read-only, evidence-backed replies shared by chat and analyst MCP."""

import re
from datetime import UTC, datetime
from typing import Any

from .intel import lookup
from .investigation import investigate, markdown, refs
from .ledger import Ledger
from .telemetry import RESPONSE

TITLES = {
    "auth_burst": "Five failed sign-ins within a minute",
    "success_after_failures": "A sign-in succeeded after repeated failures",
    "grant_after_login": "A privilege grant followed a sign-in",
    "ids": "The network sensor reported an alert",
    "peer_indicator": "The peer matched a reviewed indicator",
    "siem_alert": "Wazuh reported a high-level alert",
    "fanout": "Connections reached several ports in a minute",
    "volume_outlier": "Transfer size differed from the reviewed baseline",
    "rare_service": "A service was rare in the reviewed baseline",
    "cleartext": "The service port warrants a transport security check",
    "agent_chain": "Agent and gateway signals occurred close together",
    "new_listener": "A new listening port was reported",
    "file_change": "Watched file metadata changed",
}
PRIORITY = ("No active priority", "Review", "Elevated", "Urgent")
EVENT = re.compile(
    r"(?:#|\b(?:case|finding|alert|incident|investigate|report)\s+#?)([0-9]+)\b", re.IGNORECASE
)
CVE = re.compile(r"\bcve-\d{4}-\d{4,8}\b", re.IGNORECASE)


def title(row: dict[str, Any]) -> str:
    return " + ".join(TITLES.get(r, r.replace("_", " ").capitalize()) for r in row["rules"])


def evidence(case: dict[str, Any], scope: str) -> str:
    # Only fixed labels and numbers. No source strings, aliases, timestamps, paths or raw logs.
    snippets = []
    for row in sorted(case["timeline"], key=lambda item: item["seq"] != case["focus"])[:8]:
        status = row["review"]
        if status not in ("benign", "resolved", "unreviewed", "reopened", "investigating"):
            raise ValueError("unknown review")
        labels = ", ".join(r for r in row["rules"] if r in RESPONSE)
        snippets.append(f"#{int(row['seq'])} {labels}, priority {int(row['risk'])}/3, {status}")
    return "\n".join(
        [
            f"{scope}. Focus #{int(case['focus'])}. Selected nearby findings, focus first.",
            *snippets,
            "Correlation cannot establish identity, intent or impact.",
        ]
    )


def summary(case: dict[str, Any], view: str) -> str:
    focus = next(e for e in case["timeline"] if e["seq"] == case["focus"])
    header = f"#{focus['seq']}  {title(focus)}  ·  {PRIORITY[focus['risk']]}  ·  {focus['review']}"
    if view == "report":
        return markdown(case)
    lines = [header]
    if view == "timeline":
        for item in case["timeline"]:
            when = datetime.fromtimestamp(item["ts"], UTC).strftime("%Y-%m-%d %H:%M:%S")
            lines.append(f"{when} UTC  #{item['seq']}  {title(item)} ({item['review']})")
        if case["truncated"]:
            lines.append("Only the nearest 32 findings are shown.")
    elif view == "harden":
        for control in case["hardening"]:
            lines.append(
                f"• {control['action']} ({refs(control['evidence'])})\n  {control['verify']}"
            )
        if not case["hardening"]:
            lines.append("No active findings in this window. Check coverage separately.")
    else:
        if supporting := focus.get("evidence"):
            lines.append("Supporting records include " + refs(supporting) + ".")
        for path in case["paths"]:
            lines.append(f"{path['name']} ({refs(path['evidence'])}).")
        if not case["paths"]:
            lines.append("No active multi-stage sequence matched in this window.")
        if view == "why":
            lines.extend(f"• {r}  ·  {RESPONSE[r][1]}" for r in focus["rules"])
        elif view == "next":
            lines.append("Preserve the original logs and confirm the affected account or device.")
            lines.extend(RESPONSE[r][1] for r in focus["rules"])
            lines.append("Verify impact independently before escalating or closing the case.")
        else:
            lines.append(RESPONSE[focus["rules"][0]][1])
        if case["hardening"]:
            lines.append(case["hardening"][0]["alternative"])
    lines.append("Related records share a peer and asset. This alone cannot confirm an attack.")
    return "\n".join(lines)


class Advisor:
    def __init__(self, db: Ledger):
        self.db = db
        self.focus: int | None = None

    def case(self, seq: int | None = None) -> dict[str, Any]:
        if seq is None:
            seq = self.focus
        if seq is None:
            recent = self.db.hunt(minimum=1, limit=1)
            if not recent:
                raise LookupError("No findings yet. Check /status and sensor coverage.")
            seq = recent[0]["seq"]
        if not 1 <= seq < 2**63:
            raise LookupError("Use a finding number from /alerts.")
        try:
            case = investigate(self.db, seq)
        except ValueError:
            raise LookupError("That number is not a finding. Pick a number from /alerts.") from None
        self.focus = seq
        return case

    def findings(self, rule: str = "", minimum: int = 1) -> str:
        rows = self.db.hunt(rule=rule, minimum=minimum, limit=8)
        if not rows:
            return "No matching findings. Check /status and verify coverage before drawing conclusions."
        self.focus = rows[0]["seq"]
        results = [f"#{r['seq']}  {PRIORITY[r['risk']]}  ·  {title(r)}" for r in rows]
        return "\n".join(
            [
                "Recent findings, including reviewed items",
                *results,
                f"Ask about #{self.focus} or choose another number.",
            ]
        )

    def respond(self, view: str, arg: str = "") -> str:
        if view == "status":
            stats = self.db.summary()
            count = sum(stats["by_priority"].values())
            return (
                f"{stats['records']} records, {count} findings, {stats['training']} training rows. "
                "Counts include reviewed findings. No monitoring is started by chat."
            )
        if view == "verify":
            result = self.db.check()
            return (
                f"Checked {result['records']} records against the local ledger head. "
                "The chain is consistent. Authenticity and external checkpoints remain unverified."
            )
        if view == "rules":
            if arg:
                if arg not in RESPONSE:
                    raise LookupError("Use /rules for the exact detection names.")
                rank, advice = RESPONSE[arg]
                return f"{arg}  ·  {PRIORITY[rank]}\n{advice}"
            return "Choose a rule with /rules NAME or search with /hunt NAME.\n" + ", ".join(
                sorted(RESPONSE)
            )
        if view == "cve":
            if not CVE.fullmatch(arg):
                raise LookupError("Use /cve CVE-2021-44228 or another CVE identifier.")
            entry = lookup(arg.upper())
            match = "Listed" if entry["in_kev_snapshot"] else "Not listed"
            return (
                f"{entry['id']}  ·  {match} in the bundled CISA KEV snapshot dated {entry['as_of']}. "
                "Verify current advisories and affected versions before deciding exposure."
            )
        if view in ("alerts", "hunt", "urgent"):
            if arg and arg not in RESPONSE:
                raise LookupError("Use /hunt with an exact rule from /rules.")
            return self.findings(arg, 3 if view == "urgent" else 1)
        if view not in ("case", "timeline", "why", "harden", "next", "report"):
            raise LookupError("Unknown command. Type /help to see what I can do.")
        if arg and not re.fullmatch(r"#?[0-9]{1,19}", arg):
            raise LookupError("Use one finding number, for example /case 7.")
        seq = int(arg.lstrip("#")) if arg else None
        return summary(self.case(seq), view)


def route(text: str) -> tuple[str, str] | None:
    """Prefer narrow, explicit evidence requests. Leave unrelated conversation to the model."""
    q = " ".join(text.lower().split()).rstrip("?.!")
    if q.startswith("/"):
        cmd, _, arg = q[1:].partition(" ")
        return cmd, arg
    if q in {"help", "what can you do", "how does this work"}:
        return "help", ""
    if q in {"hi", "hello", "hey", "hi umbra", "hello umbra"}:
        return "hello", ""
    if re.search(
        r"^(?:(?:please|can you|could you) )*(?:block|quarantine|isolate|disable|delete|execute|run a command|stop monitoring|start monitoring)\b",
        q,
    ):
        return "boundary", ""
    if cve := CVE.search(q):
        return "cve", cve.group()
    if q in (
        "status",
        "overview",
        "show status",
        "how many alerts",
        "what is my status",
        "show my dashboard",
        "how many findings",
    ):
        return "status", ""
    if q in (
        "verify",
        "verify evidence",
        "verify the evidence",
        "check the ledger",
        "verify the ledger",
    ):
        return "verify", ""
    if q in (
        "rules",
        "list rules",
        "what rules are available",
        "show detection rules",
        "show the rules",
    ):
        return "rules", ""
    if q in (
        "how do i monitor my network",
        "how can i monitor my network",
        "how do i monitor my endpoint",
    ):
        return "monitor", ""
    if q.startswith(("hunt ", "find ", "show ", "explain ")):
        for word in q.split():
            if word in RESPONSE:
                return ("rules" if q.startswith("explain ") else "hunt"), word
    if q.startswith(("hunt ", "find ", "show ", "list ", "any ", "are there ")):
        for phrase, rule in {
            "failed logins": "auth_burst",
            "failed sign-ins": "auth_burst",
            "suspicious logins": "success_after_failures",
            "privilege grants": "grant_after_login",
            "unusual transfers": "volume_outlier",
            "malware alerts": "malware_alert",
            "new listeners": "new_listener",
            "new ports": "new_listener",
            "mcp changes": "tool_change",
            "indicator matches": "peer_indicator",
        }.items():
            if phrase in q:
                return "hunt", rule
    match = EVENT.search(q)
    seq = match[1] if match else ""
    if (
        not seq
        and re.search(r"\b(alerts|findings|incidents|threats)\b", q)
        and (
            q.startswith(
                (
                    "show",
                    "list",
                    "any",
                    "recent",
                    "latest",
                    "what",
                    "do i have",
                    "are there",
                    "give me",
                    "find",
                    "urgent",
                    "high priority",
                )
            )
            or q in ("alerts", "findings", "incidents", "threats")
        )
    ):
        return ("urgent" if re.search(r"\b(urgent|critical|high priority)\b", q) else "alerts"), ""
    if q in (
        "what happened",
        "what happened here",
        "what happened there",
        "investigate",
        "investigate it",
        "explain it",
        "tell me more",
        "explain that",
        "is this an attack",
        "is this serious",
        "what does that mean",
        "what does this mean",
        "summarize this case",
    ):
        return "case", ""
    if q in (
        "latest incident",
        "latest alert",
        "investigate the latest alert",
        "show the latest finding",
    ):
        return "latest", ""
    if q in (
        "report",
        "write a report",
        "write an incident report",
        "generate a report",
        "give me a report",
        "summarize the incident",
    ) or ("report" in q and (seq or "incident report" in q or "this case" in q)):
        return "report", seq
    if q in (
        "timeline",
        "show timeline",
        "show the timeline",
        "what happened first",
        "show me the timeline",
    ) or (seq and "timeline" in q):
        return "timeline", seq
    if q in (
        "how can i prevent this",
        "how do i prevent this",
        "how do i harden this",
        "what should i harden",
        "hardening",
        "hardening recommendations",
    ) or (seq and "harden" in q):
        return "harden", seq
    if q in (
        "what should i do",
        "what should i do next",
        "what now",
        "next steps",
        "how should i respond",
        "what should i check",
        "what next",
        "how can i fix this",
    ) or (seq and ("next" in q or "respond" in q)):
        return "next", seq
    if q in (
        "why",
        "why was this flagged",
        "why was it flagged",
        "why is it suspicious",
        "why is that suspicious",
        "why is this suspicious",
    ) or (seq and "why" in q):
        return "why", seq
    if seq and (
        q.startswith("#")
        or re.search(r"\b(investigate|finding|case|incident|alert|explain|review)\b", q)
    ):
        return "case", seq
    return None
