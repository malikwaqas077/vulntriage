"""Build everything: synthetic estates -> scanner CSVs -> ingest -> evaluate -> results/."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulntriage import rank  # noqa: E402
from vulntriage.intel import load_snapshot  # noqa: E402
from vulntriage.pipeline import assemble, evaluate, kev_check, load_customer  # noqa: E402
from vulntriage.synth import CUSTOMERS, build_estates, write_estates  # noqa: E402


def main() -> None:
    intel = load_snapshot()
    estates = build_estates(intel)
    est_dir = ROOT / "data" / "estates"
    write_estates(estates, est_dir)
    dates = estates["scan_dates"]
    customers = [load_customer(est_dir / cid, intel, dates) for cid, _, _ in CUSTOMERS]
    ev, lab = evaluate(customers)
    final = rank.Ranker().fit([f for c in customers for f in c["all"]],
                              [c["truth"][(f["host"], f["cve"])] for c in customers for f in c["all"]])
    names = {cid: name for cid, name, _ in CUSTOMERS}
    blobs = assemble(customers, names, ev, dates)
    res = ROOT / "results"
    res.mkdir(exist_ok=True)
    metrics = {
        "intel": intel.meta,
        "findings": sum(len(c["all"]) for c in customers),
        "hosts": sum(len(c["assets"]) for c in customers),
        "customers": len(customers),
        "evaluation": "leave-two-customers-out, 3 folds; capacity = top 10% of findings",
        "methods": ev["methods"],
        "model_weights": final.weights(),
        "real_data_kev_check": kev_check(intel),
    }
    (res / "metrics.json").write_text(json.dumps(metrics, indent=1))
    import numpy as np
    y = lab["labels"]
    curves = {}
    for w in ("cvss", "epss", "model"):
        sc = np.array([ev["oof"][k][w] for k in lab["keys"]])
        cum = np.cumsum(y[np.argsort(-sc, kind="stable")]) / y.sum()
        idx = np.linspace(0, len(cum) - 1, 60).astype(int)
        curves[w] = {"fixed_pct": [round(100 * (i + 1) / len(cum), 1) for i in idx], "caught_pct": [round(100 * float(cum[i]), 1) for i in idx]}
    (res / "curves.json").write_text(json.dumps(curves))
    (res / "model.json").write_text(json.dumps(rank.to_json(final), indent=1))
    (res / "customers.json").write_text(json.dumps(blobs, indent=1, default=str))
    for b in blobs:
        (res / f"report_{b['id']}.md").write_text(b["report_md"])
    print(json.dumps({k: metrics[k] for k in ("findings", "hosts", "methods", "real_data_kev_check")}, indent=1))


if __name__ == "__main__":
    main()
