"""Parse a scanner export plus the customer's asset list into enriched findings.

Strict on input: unknown columns are ignored, missing required ones raise, malformed CVE ids
are rejected row by row and reported back rather than silently dropped.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field

from vulntriage.intel import Intel

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
REQUIRED = ("CVE", "Host")


@dataclass
class IngestResult:
    findings: list[dict]
    rejected: list[dict] = field(default_factory=list)
    unknown_hosts: list[str] = field(default_factory=list)


def read_assets(text: str) -> dict:
    assets = {}
    for r in csv.DictReader(io.StringIO(text)):
        assets[r["host"].strip()] = {
            "role": r.get("role", "unknown").strip(),
            "internet_facing": str(r.get("internet_facing", "")).strip().lower() in ("true", "1", "yes"),
            "criticality": max(1, min(3, int(r.get("criticality") or 2))),
        }
    return assets


def read_scan(text: str, assets: dict, intel: Intel, customer: str = "") -> IngestResult:
    reader = csv.DictReader(io.StringIO(text))
    cols = reader.fieldnames or []
    missing = [c for c in REQUIRED if c not in cols]
    if missing:
        raise ValueError(f"scanner export is missing columns: {', '.join(missing)}")
    out = IngestResult(findings=[])
    seen = set()
    unknown = set()
    for n, r in enumerate(reader, start=2):
        cve = (r.get("CVE") or "").strip().upper()
        host = (r.get("Host") or "").strip()
        if not CVE_RE.match(cve) or not host:
            out.rejected.append({"line": n, "cve": cve, "host": host, "reason": "bad CVE id or empty host"})
            continue
        if (host, cve) in seen:
            continue  # same CVE reported on several ports: one remediation item
        seen.add((host, cve))
        a = assets.get(host)
        if a is None:
            unknown.add(host)
            a = {"role": "unknown", "internet_facing": False, "criticality": 2}
        f = intel.enrich(cve)
        if f["cvss"] is None and (r.get("CVSS v3.0 Base Score") or "").strip():
            try:
                f["cvss"] = float(r["CVSS v3.0 Base Score"])
            except ValueError:
                pass
        f.update({"customer": customer, "host": host, "role": a["role"], "internet_facing": a["internet_facing"],
                  "criticality": a["criticality"], "first_seen": (r.get("First Seen") or "").strip(),
                  "port": (r.get("Port") or "").strip(), "scanner_name": (r.get("Name") or "").strip(),
                  "asset_known": host in assets})
        out.findings.append(f)
    out.unknown_hosts = sorted(unknown)
    return out
