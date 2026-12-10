"""Synthetic SME estates and scanner exports.

Customers, hosts, which CVE sits on which host, scan dates and the "exploited in the window"
label are all invented. The CVE ids, KEV entries, EPSS scores and CVSS vectors they point at
are real (see data/intel/meta.json for the snapshot date).
"""
from __future__ import annotations

import csv
import math
from datetime import date, timedelta
from pathlib import Path

import numpy as np

from vulntriage.intel import Intel

CUSTOMERS = (
    ("C01", "Northfield Dental Group (fictional)", 26),
    ("C02", "Brackmill Freight Ltd (fictional)", 34),
    ("C03", "Wellbrook Accountants LLP (fictional)", 18),
    ("C04", "Riverside Care Homes (fictional)", 30),
    ("C05", "Kestrel Print Works (fictional)", 22),
    ("C06", "Daleford Solicitors (fictional)", 20),
)

# role, internet-facing, business criticality (1 low .. 3 high), share of hosts
ROLES = (
    ("firewall-vpn", True, 3, 0.05),
    ("web-server", True, 2, 0.07),
    ("mail-gateway", True, 3, 0.04),
    ("remote-desktop-gateway", True, 3, 0.03),
    ("domain-controller", False, 3, 0.05),
    ("finance-server", False, 3, 0.05),
    ("file-server", False, 2, 0.07),
    ("backup-server", False, 3, 0.04),
    ("workstation", False, 1, 0.52),
    ("printer", False, 1, 0.08),
)

SCAN_DATES = (date(2026, 11, 26), date(2026, 12, 10))
SCAN_COLUMNS = ["Plugin ID", "CVE", "CVSS v3.0 Base Score", "Risk", "Host", "Protocol", "Port", "Name", "First Seen"]


def _risk(cvss: float | None) -> str:
    if cvss is None:
        return "None"
    return "Critical" if cvss >= 9 else "High" if cvss >= 7 else "Medium" if cvss >= 4 else "Low"


def hidden_risk(f: dict, rng: np.random.Generator) -> int:
    """Synthetic ground truth: was this finding exploited against the customer in the 90-day window?

    Not visible to the ranking model. It mixes real intel signals with the host context a
    scanner score ignores, plus noise. Real labels would come from Redpalm's incident records.
    """
    cvss = f["cvss"] if f["cvss"] is not None else 6.0
    z = (-5.4 + 2.1 * f["in_kev"] + 0.9 * f["kev_ransomware"] + 3.2 * f["epss"]
         + 1.4 * (f["epss_percentile"] > 0.95) + 1.5 * f["internet_facing"] + 0.55 * (f["criticality"] - 2)
         + 0.18 * (cvss - 7) + 0.5 * f["network_vector"] + 0.3 * f["no_user_action"] + rng.normal(0, 0.7))
    return int(rng.random() < 1 / (1 + math.exp(-z)))


def build_estates(intel: Intel, seed: int = 752) -> dict:
    rng = np.random.default_rng(seed)
    pool = sorted(set(intel.epss) | set(intel.kev))
    weights = np.array([0.55 if c in intel.kev else (0.8 if intel.epss.get(c, (0, 0))[0] > 0.1 else 1.0) for c in pool])
    weights /= weights.sum()
    customers = []
    for cid, name, n_hosts in CUSTOMERS:
        role_names = [r[0] for r in ROLES]
        shares = np.array([r[3] for r in ROLES])
        assets = []
        for i in range(n_hosts):
            role = ROLES[0] if i == 0 else ROLES[int(rng.choice(len(ROLES), p=shares / shares.sum()))]
            host = f"{cid.lower()}-{role[0].split('-')[0]}-{i:02d}"
            assets.append({"host": host, "role": role[0], "internet_facing": role[1], "criticality": role[2],
                           "ip": f"10.{int(cid[1:])}.{i // 250}.{10 + i % 250}"})
        findings = []
        for a in assets:
            k = int(rng.integers(2, 9 if a["role"] == "workstation" else 13))
            for cve in rng.choice(pool, size=k, replace=False, p=weights):
                e = intel.enrich(str(cve))
                first = SCAN_DATES[0] - timedelta(days=int(rng.integers(0, 75)))
                f = {**e, **{k2: a[k2] for k2 in ("host", "role", "internet_facing", "criticality")},
                     "customer": cid, "first_seen": first.isoformat(),
                     "port": int(rng.choice([443, 22, 3389, 445, 80, 25, 8443, 0])),
                     "plugin_id": int(rng.integers(100000, 260000))}
                f["exploited"] = hidden_risk(f, rng)
                # Between scans roughly a quarter get fixed; exploited-and-fixed is possible.
                f["in_scan"] = [True, bool(rng.random() > 0.27)]
                findings.append(f)
            for cve in rng.choice(pool, size=int(rng.integers(0, 3)), replace=False, p=weights):
                e = intel.enrich(str(cve))
                f = {**e, **{k2: a[k2] for k2 in ("host", "role", "internet_facing", "criticality")},
                     "customer": cid, "first_seen": (SCAN_DATES[1] - timedelta(days=int(rng.integers(0, 13)))).isoformat(),
                     "port": int(rng.choice([443, 22, 3389, 445, 80])), "plugin_id": int(rng.integers(100000, 260000))}
                f["exploited"] = hidden_risk(f, rng)
                f["in_scan"] = [False, True]
                findings.append(f)
        customers.append({"id": cid, "name": name, "assets": assets, "findings": findings})
    return {"customers": customers, "scan_dates": [d.isoformat() for d in SCAN_DATES]}


def write_estates(estates: dict, out: Path) -> None:
    """Write the files a managed-service provider would actually receive: asset list + scanner CSVs."""
    for c in estates["customers"]:
        d = out / c["id"]
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "assets.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["host", "ip", "role", "internet_facing", "criticality"])
            w.writeheader()
            w.writerows({k: a[k] for k in w.fieldnames} for a in c["assets"])
        for i, day in enumerate(estates["scan_dates"]):
            with open(d / f"scan_{day}.csv", "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(SCAN_COLUMNS)
                for f in c["findings"]:
                    if f["in_scan"][i]:
                        w.writerow([f["plugin_id"], f["cve"], "" if f["cvss"] is None else f["cvss"], _risk(f["cvss"]),
                                    f["host"], "tcp", f["port"], f["title"], f["first_seen"]])
        with open(d / "truth.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["host", "cve", "exploited"])
            for f in c["findings"]:
                w.writerow([f["host"], f["cve"], f["exploited"]])
