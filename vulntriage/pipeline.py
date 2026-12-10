"""End to end: scanner files -> enriched findings -> held-out ranking -> SLAs, alerts, reports."""
from __future__ import annotations

import csv
from datetime import date
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

from vulntriage import rank, workflow
from vulntriage.ingest import read_assets, read_scan
from vulntriage.intel import Intel
from vulntriage.report import customer_report

FOLDS = (("C01", "C02"), ("C03", "C04"), ("C05", "C06"))


def load_customer(folder: Path, intel: Intel, scan_dates: list[str]) -> dict:
    assets = read_assets((folder / "assets.csv").read_text())
    scans = [read_scan((folder / f"scan_{d}.csv").read_text(), assets, intel, folder.name) for d in scan_dates]
    truth = {}
    with open(folder / "truth.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            truth[(r["host"], r["cve"])] = int(r["exploited"])
    every = {}
    for s in scans:
        for f in s.findings:
            every.setdefault((f["host"], f["cve"]), f)
    return {"id": folder.name, "assets": assets, "scans": scans, "all": list(every.values()), "truth": truth}


def evaluate(customers: list[dict]) -> tuple[dict, dict]:
    """Leave-two-customers-out: every finding is scored by a model that never saw its customer."""
    rankers, oof = {}, {}
    for held in FOLDS:
        train = [f for c in customers if c["id"] not in held for f in c["all"]]
        y = [next(c for c in customers if c["id"] == f["customer"])["truth"][(f["host"], f["cve"])] for f in train]
        r = rank.Ranker().fit(train, y)
        for c in customers:
            if c["id"] in held:
                rankers[c["id"]] = r
                for which in ("model", "boosted", "cvss", "epss"):
                    s = r.score(c["all"], which)
                    for f, v in zip(c["all"], s):
                        oof.setdefault((c["id"], f["host"], f["cve"]), {})[which] = float(v)
    keys = [(c["id"], f["host"], f["cve"]) for c in customers for f in c["all"]]
    labels = np.array([next(c for c in customers if c["id"] == k[0])["truth"][(k[1], k[2])] for k in keys])
    metrics = {w: rank.capacity_metrics(np.array([oof[k][w] for k in keys]), labels)
               for w in ("cvss", "epss", "model", "boosted")}
    return {"methods": metrics, "rankers": rankers, "oof": oof}, {"labels": labels, "keys": keys}


def kev_check(intel: Intel) -> dict:
    """Real data only: on the sampled CVEs, how well does each public score pick out KEV-listed ones?"""
    rows = [(c in intel.kev, intel.epss.get(c, (0, 0))[0], (intel.nvd.get(c) or {}).get("cvss"))
            for c in sorted(set(intel.epss) | set(intel.kev))]
    rows = [r for r in rows if r[2] is not None]
    if len(rows) < 30:
        return {"n": len(rows), "note": "not enough NVD CVSS records in the snapshot"}
    y = np.array([r[0] for r in rows], dtype=int)
    return {"n": len(rows), "kev": int(y.sum()),
            "auc_cvss": round(float(roc_auc_score(y, [r[2] for r in rows])), 3),
            "auc_epss": round(float(roc_auc_score(y, [r[1] for r in rows])), 3),
            "note": "EPSS already uses exploitation evidence, so it is not independent of KEV. Read this as a sanity check."}


def assemble(customers: list[dict], names: dict, ev: dict, scan_dates: list[str]) -> list[dict]:
    as_of = date.fromisoformat(scan_dates[-1])
    out = []
    for c in customers:
        r = ev["rankers"][c["id"]]
        canon = {(f["host"], f["cve"]): f for f in c["all"]}
        before = [canon[(f["host"], f["cve"])] for f in c["scans"][0].findings]
        after = [canon[(f["host"], f["cve"])] for f in c["scans"][1].findings]
        for f in c["all"]:
            f["score"] = round(ev["oof"][(c["id"], f["host"], f["cve"])]["model"], 4)
            f["priority"] = rank.priority(f["score"], f)
            f["explain"] = r.explain(f)
            f["sla"] = workflow.sla(f, as_of)
            f["exploited_truth"] = c["truth"][(f["host"], f["cve"])]
        diff = workflow.compare_scans(before, after)
        alerts = workflow.alerts(diff, after, date.fromisoformat(scan_dates[0]))
        blob = {"id": c["id"], "name": names[c["id"]], "scan_date": scan_dates[-1], "prev_scan_date": scan_dates[0],
                "open": after, "fixed": diff["fixed"], "alerts": alerts,
                "diff_counts": {k: len(v) for k, v in diff.items()},
                "assets": [{"host": h, **a} for h, a in c["assets"].items()],
                "rejected": [x for s in c["scans"] for x in s.rejected],
                "unknown_hosts": sorted({h for s in c["scans"] for h in s.unknown_hosts})}
        blob["report_md"] = customer_report(blob)
        out.append(blob)
    return out
