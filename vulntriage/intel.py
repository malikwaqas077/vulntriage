"""External threat intelligence: CISA KEV, FIRST EPSS and NVD CVSS.

The repo ships a snapshot (data/intel/) so the demo runs offline and gives the same numbers
every time. The fetch_* functions pull the live feeds; they take an `opener` so tests can
replace the network.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INTEL = ROOT / "data" / "intel"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"


def _get(url: str, opener=None) -> bytes:
    if opener is not None:
        return opener(url)
    if not url.startswith("https://"):
        raise ValueError("only https feeds are allowed")
    req = urllib.request.Request(url, headers={"User-Agent": "vulntriage-demo"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # nosec B310
        return resp.read()


def fetch_kev(opener=None) -> dict:
    """Live CISA Known Exploited Vulnerabilities catalogue, keyed by CVE id."""
    blob = json.loads(_get(KEV_URL, opener))
    return {v["cveID"]: v for v in blob["vulnerabilities"]}


def fetch_epss(opener=None) -> dict:
    """Live FIRST EPSS scores: {cve: (probability, percentile)}."""
    raw = _get(EPSS_URL, opener)
    text = gzip.decompress(raw).decode() if raw[:2] == b"\x1f\x8b" else raw.decode()
    lines = [l for l in text.splitlines() if not l.startswith("#")]
    return {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(io.StringIO("\n".join(lines)))}


def parse_nvd(blob: dict) -> dict | None:
    vulns = blob.get("vulnerabilities") or []
    if not vulns:
        return None
    cve = vulns[0]["cve"]
    metrics = cve.get("metrics", {})
    data = None
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            break
    return {
        "id": cve["id"],
        "published": cve.get("published"),
        "cvss": data["baseScore"] if data else None,
        "vector": data["vectorString"] if data else None,
        "cwe": [w["description"][0]["value"] for w in cve.get("weaknesses", [])][:3],
        "desc": cve["descriptions"][0]["value"][:300],
    }


def fetch_nvd(cve: str, opener=None) -> dict | None:
    return parse_nvd(json.loads(_get(NVD_URL.format(cve=cve), opener)))


@dataclass
class Intel:
    kev: dict
    epss: dict
    nvd: dict
    meta: dict = field(default_factory=dict)

    def enrich(self, cve: str) -> dict:
        k = self.kev.get(cve)
        e = self.epss.get(cve, (0.0, 0.0))
        n = self.nvd.get(cve) or {}
        vector = n.get("vector") or ""
        return {
            "cve": cve,
            "in_kev": k is not None,
            "kev_ransomware": bool(k and k.get("knownRansomwareCampaignUse") == "Known"),
            "kev_added": k.get("dateAdded") if k else None,
            "epss": e[0],
            "epss_percentile": e[1],
            "cvss": n.get("cvss"),
            "vector": vector,
            "network_vector": "AV:N" in vector,
            "no_privileges": "PR:N" in vector,
            "no_user_action": "UI:N" in vector,
            "published": n.get("published"),
            "cwe": n.get("cwe", []),
            "title": (k or {}).get("vulnerabilityName") or (n.get("desc") or cve).split(". ")[0][:110],
        }


def load_snapshot(path: Path = INTEL) -> Intel:
    kev = json.loads((path / "kev_subset.json").read_text())
    epss = {}
    with open(path / "epss_subset.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            epss[r["cve"]] = (float(r["epss"]), float(r["percentile"]))
    nvd = {}
    nvd_path = path / "nvd_subset.jsonl"
    if nvd_path.exists():
        for line in nvd_path.read_text().splitlines():
            rec = json.loads(line)
            nvd[rec["id"]] = rec
    meta = json.loads((path / "meta.json").read_text()) if (path / "meta.json").exists() else {}
    return Intel(kev, epss, nvd, meta)
