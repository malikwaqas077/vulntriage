"""REST API: the shape VMaaS Pro's integration layer could take.

Run: uvicorn vulntriage.api:app --port 8000   (docs at /docs)
Every route except /health needs the X-API-Key header. The key comes from VULNTRIAGE_API_KEY;
if that is unset the demo key "demo-key" is accepted and /health says so.
"""
from __future__ import annotations

import hmac
import json
import os
from datetime import date
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Security, UploadFile
from fastapi.security import APIKeyHeader

from vulntriage import rank, workflow
from vulntriage.ingest import read_assets, read_scan
from vulntriage.intel import load_snapshot
from vulntriage.report import customer_report

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
MAX_UPLOAD = 2_000_000

app = FastAPI(title="VulnTriage API", version="0.1.0",
              description="Demonstrator. Synthetic estates, real public CVE intelligence (KEV, EPSS, NVD).")
_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def _key() -> str:
    return os.environ.get("VULNTRIAGE_API_KEY", "demo-key")


def require_key(key: str | None = Security(_header)) -> None:
    if not key or not hmac.compare_digest(key, _key()):
        raise HTTPException(status_code=401, detail="missing or wrong X-API-Key")


def _customers() -> list[dict]:
    return json.loads((RES / "customers.json").read_text())


def _customer(cid: str) -> dict:
    for c in _customers():
        if c["id"] == cid:
            return c
    raise HTTPException(status_code=404, detail="unknown customer")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "demo_key": "VULNTRIAGE_API_KEY" not in os.environ}


@app.get("/customers", dependencies=[Depends(require_key)])
def customers() -> list[dict]:
    return [{"id": c["id"], "name": c["name"], "open": len(c["open"]), "alerts": len(c["alerts"])} for c in _customers()]


@app.get("/customers/{cid}/findings", dependencies=[Depends(require_key)])
def findings(cid: str, top: int = 20, priority: str | None = None) -> list[dict]:
    if not 1 <= top <= 500:
        raise HTTPException(status_code=422, detail="top must be 1..500")
    rows = sorted(_customer(cid)["open"], key=lambda f: -f["score"])
    if priority:
        rows = [f for f in rows if f["priority"] == priority.upper()]
    keep = ("host", "role", "cve", "title", "priority", "score", "in_kev", "epss", "cvss", "internet_facing", "explain", "sla")
    return [{k: f[k] for k in keep} for f in rows[:top]]


@app.get("/customers/{cid}/alerts", dependencies=[Depends(require_key)])
def customer_alerts(cid: str) -> list[dict]:
    return _customer(cid)["alerts"]


@app.get("/customers/{cid}/report", dependencies=[Depends(require_key)])
def report(cid: str) -> dict:
    return {"markdown": _customer(cid)["report_md"]}


@app.post("/triage", dependencies=[Depends(require_key)])
async def triage(scan: UploadFile = File(...), assets: UploadFile = File(...), name: str = Form("Uploaded customer")) -> dict:
    """Rank an uploaded scanner CSV against an uploaded asset CSV with the trained model."""
    raw_scan, raw_assets = await scan.read(MAX_UPLOAD + 1), await assets.read(MAX_UPLOAD + 1)
    if len(raw_scan) > MAX_UPLOAD or len(raw_assets) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="file too large for the demo (2 MB)")
    try:
        result = read_scan(raw_scan.decode("utf-8-sig"), read_assets(raw_assets.decode("utf-8-sig")), load_snapshot(), "UPLOAD")
    except (ValueError, KeyError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    model = rank.from_json(json.loads((RES / "model.json").read_text()))
    scores = model.score(result.findings) if result.findings else []
    for f, s in zip(result.findings, scores):
        f["score"] = round(float(s), 4)
        f["priority"] = rank.priority(f["score"], f)
        f["explain"] = model.explain(f)
        f["sla"] = workflow.sla(f, date.today())
    blob = {"id": "UPLOAD", "name": name, "scan_date": date.today().isoformat(), "prev_scan_date": "n/a",
            "open": result.findings, "alerts": [], "diff_counts": {"fixed": 0, "new": len(result.findings)}}
    ranked = sorted(result.findings, key=lambda f: -f["score"])
    return {"ranked": [{k: f[k] for k in ("host", "cve", "title", "priority", "score", "explain")} for f in ranked],
            "rejected": result.rejected, "unknown_hosts": result.unknown_hosts, "report_markdown": customer_report(blob)}
