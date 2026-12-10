"""Cut the live feeds in data/raw/ down to the sampled CVEs and write data/intel/ (committed).

data/raw/ holds the full KEV JSON, the EPSS csv.gz and the NVD lookups (nvd_cache.jsonl),
fetched on the date in meta.json. It is not committed.
"""
from __future__ import annotations

import csv
import gzip
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW, OUT = ROOT / "data" / "raw", ROOT / "data" / "intel"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    sample = json.loads((ROOT / "data" / "cve_sample.json").read_text())
    want = set(sample)
    kev_blob = json.loads((RAW / "kev.json").read_text())
    kev = {v["cveID"]: v for v in kev_blob["vulnerabilities"] if v["cveID"] in want}
    (OUT / "kev_subset.json").write_text(json.dumps(kev, indent=1, sort_keys=True))
    with gzip.open(RAW / "epss.csv.gz", "rt") as fh:
        header = fh.readline().strip()
        rows = [r for r in csv.DictReader(fh) if r["cve"] in want]
    with open(OUT / "epss_subset.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["cve", "epss", "percentile"])
        w.writeheader()
        w.writerows(sorted(rows, key=lambda r: r["cve"]))
    # CVSS v3 per CVE: NVD API 2.0 first, then the CVE List V5 record (CNA or CISA-ADP score).
    merged: dict[str, dict] = {}
    for name, source in (("cvelist_cache.jsonl", None), ("nvd_cache.jsonl", "nvd")):
        cache = RAW / name
        if not cache.exists():
            continue
        for line in cache.read_text().splitlines():
            rec = json.loads(line)
            if rec["id"] not in want or rec.get("missing"):
                continue
            if source:
                rec["cvss_source"] = source
            old = merged.get(rec["id"])
            if old is None or (rec.get("cvss") is not None) or old.get("cvss") is None:
                if old is not None and rec.get("cvss") is None:
                    continue
                merged[rec["id"]] = {k: v for k, v in rec.items() if k != "err"}
    nvd_lines = [json.dumps(merged[k], sort_keys=True) for k in sorted(merged)]
    (OUT / "nvd_subset.jsonl").write_text("\n".join(sorted(nvd_lines)) + ("\n" if nvd_lines else ""))
    meta = {
        "kev_catalog_version": kev_blob["catalogVersion"],
        "kev_total": kev_blob["count"],
        "epss_header": header,
        "sampled_cves": len(sample),
        "sampled_in_kev": len(kev),
        "cve_records": len(nvd_lines),
        "with_cvss_v3": sum(1 for r in merged.values() if r.get("cvss") is not None),
        "cvss_from_nvd": sum(1 for r in merged.values() if r.get("cvss_source") == "nvd" and r.get("cvss") is not None),
        "sample_rule": "120 KEV CVEs (2018+), 80 non-KEV CVEs with EPSS > 0.1, 300 random non-KEV CVEs (2018+); seed 752",
    }
    (OUT / "meta.json").write_text(json.dumps(meta, indent=1))
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
