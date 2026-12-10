"""Remediation SLAs, scan-to-scan monitoring and alerts."""
from __future__ import annotations

from datetime import date, timedelta

SLA_DAYS = {"P1": 7, "P2": 30, "P3": 60, "P4": 90}


def sla(finding: dict, as_of: date) -> dict:
    first = date.fromisoformat(finding["first_seen"]) if finding.get("first_seen") else as_of
    due = first + timedelta(days=SLA_DAYS[finding["priority"]])
    return {"due": due.isoformat(), "days_left": (due - as_of).days, "overdue": due < as_of}


def compare_scans(before: list[dict], after: list[dict]) -> dict:
    key = lambda f: (f["host"], f["cve"])  # noqa: E731
    b, a = {key(f): f for f in before}, {key(f): f for f in after}
    return {"new": [a[k] for k in a.keys() - b.keys()], "fixed": [b[k] for k in b.keys() - a.keys()],
            "still_open": [a[k] for k in a.keys() & b.keys()]}


def alerts(diff: dict, after: list[dict], since: date) -> list[dict]:
    """What would page the on-call engineer after the latest scan."""
    out = []
    for f in diff["new"]:
        if f["priority"] == "P1":
            out.append({"kind": "new P1 finding", "host": f["host"], "cve": f["cve"],
                        "why": f"{f['title']} on a {'internet-facing ' if f['internet_facing'] else ''}{f['role']}"})
    for f in after:
        if f.get("kev_added") and date.fromisoformat(f["kev_added"]) >= since:
            out.append({"kind": "newly listed in KEV", "host": f["host"], "cve": f["cve"],
                        "why": f"CISA added it to KEV on {f['kev_added']}; it was already open on this host"})
    return out
