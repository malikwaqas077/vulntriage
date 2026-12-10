import gzip
import json
from datetime import date

import numpy as np
import pytest
from fastapi.testclient import TestClient

from vulntriage import intel as intel_mod
from vulntriage import rank, workflow
from vulntriage.ingest import read_assets, read_scan
from vulntriage.intel import Intel, load_snapshot

ASSETS = "host,ip,role,internet_facing,criticality\nfw-01,10.0.0.1,firewall-vpn,True,3\nws-01,10.0.0.2,workstation,False,1\n"


@pytest.fixture(scope="module")
def intel():
    return load_snapshot()


def tiny_intel():
    kev = {"CVE-2024-0001": {"cveID": "CVE-2024-0001", "vulnerabilityName": "Example VPN RCE", "knownRansomwareCampaignUse": "Known", "dateAdded": "2026-12-01"}}
    epss = {"CVE-2024-0001": (0.9, 0.99), "CVE-2024-0002": (0.001, 0.1)}
    nvd = {"CVE-2024-0001": {"cvss": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "desc": "x"},
           "CVE-2024-0002": {"cvss": 9.1, "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H", "desc": "Local bug. More."}}
    return Intel(kev, epss, nvd)


def test_snapshot_is_real_and_consistent(intel):
    assert intel.meta["sampled_cves"] == 500
    assert len(intel.kev) == intel.meta["sampled_in_kev"] == 120
    assert all(k.startswith("CVE-") for k in intel.kev)
    assert all(0 <= e <= 1 and 0 <= p <= 1 for e, p in intel.epss.values())


def test_enrich_reads_vector_flags():
    f = tiny_intel().enrich("CVE-2024-0001")
    assert f["in_kev"] and f["kev_ransomware"] and f["network_vector"] and f["no_user_action"]
    g = tiny_intel().enrich("CVE-2024-0002")
    assert not g["in_kev"] and not g["network_vector"] and g["title"] == "Local bug"


def test_enrich_unknown_cve_is_safe():
    f = tiny_intel().enrich("CVE-2099-99999")
    assert f["epss"] == 0 and f["cvss"] is None and not f["in_kev"]


def test_fetchers_parse_feeds_without_network():
    kev_blob = json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-1"}]}).encode()
    epss_blob = gzip.compress(b"#model_version:x\ncve,epss,percentile\nCVE-2024-1,0.5,0.9\n")
    nvd_blob = json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2024-1", "published": "2024", "descriptions": [{"value": "d"}],
                           "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}}]}}}]}).encode()
    assert "CVE-2024-1" in intel_mod.fetch_kev(opener=lambda u: kev_blob)
    assert intel_mod.fetch_epss(opener=lambda u: epss_blob)["CVE-2024-1"] == (0.5, 0.9)
    assert intel_mod.fetch_nvd("CVE-2024-1", opener=lambda u: nvd_blob)["cvss"] == 7.5


def test_fetch_refuses_plain_http():
    with pytest.raises(ValueError):
        intel_mod._get("http://example.com/feed")


def test_ingest_validates_rows():
    scan = ("CVE,Host,Port,Name,First Seen\nCVE-2024-0001,fw-01,443,a,2026-12-01\n"
            "CVE-2024-0001,fw-01,8443,a,2026-12-01\nNOT-A-CVE,fw-01,1,b,\nCVE-2024-0002,ghost-99,22,c,2026-11-01\n")
    r = read_scan(scan, read_assets(ASSETS), tiny_intel())
    assert len(r.findings) == 2  # duplicate port merged
    assert r.rejected[0]["line"] == 4
    assert r.unknown_hosts == ["ghost-99"]


def test_ingest_requires_columns():
    with pytest.raises(ValueError, match="missing columns"):
        read_scan("Host,Port\nfw-01,1\n", {}, tiny_intel())


def test_criticality_is_clamped():
    a = read_assets("host,role,internet_facing,criticality\nx,y,yes,9\n")
    assert a["x"]["criticality"] == 3 and a["x"]["internet_facing"]


def _toy(n=400, seed=1):
    rng = np.random.default_rng(seed)
    out, y = [], []
    for _ in range(n):
        kev = rng.random() < 0.2
        f = {"in_kev": kev, "kev_ransomware": kev and rng.random() < 0.3, "epss": float(rng.random() ** 3),
             "epss_percentile": float(rng.random()), "cvss": float(rng.uniform(3, 10)), "network_vector": bool(rng.random() < 0.6),
             "no_user_action": bool(rng.random() < 0.5), "internet_facing": bool(rng.random() < 0.2), "criticality": int(rng.integers(1, 4))}
        out.append(f)
        y.append(int(rng.random() < (0.7 if kev and f["internet_facing"] else 0.05 + 0.5 * f["epss"])))
    return out, y


def test_ranker_learns_and_explains():
    X, y = _toy()
    r = rank.Ranker().fit(X, y)
    m = rank.capacity_metrics(r.score(X), np.array(y))
    assert m["auc"] > 0.7
    ex = r.explain(X[0])
    assert len(ex) == 3 and abs(ex[0]["contribution"]) >= abs(ex[-1]["contribution"])


def test_model_json_round_trip():
    X, y = _toy()
    r = rank.Ranker().fit(X, y)
    r2 = rank.from_json(json.loads(json.dumps(rank.to_json(r))))
    assert np.allclose(r.score(X), r2.score(X))


def test_model_json_rejects_other_features():
    X, y = _toy()
    blob = rank.to_json(rank.Ranker().fit(X, y))
    blob["features"] = blob["features"][::-1]
    with pytest.raises(ValueError):
        rank.from_json(blob)


def test_capacity_metrics_perfect_and_worst():
    y = np.array([1, 1, 0, 0, 0, 0, 0, 0, 0, 0])
    best = rank.capacity_metrics(np.arange(10, 0, -1, dtype=float), y, capacity=0.2)
    assert best["caught_in_top_pct"] == 100 and best["fix_to_cover_80_pct"] == 2
    worst = rank.capacity_metrics(np.arange(10, dtype=float), y, capacity=0.2)
    assert worst["caught_in_top_pct"] == 0


def test_kev_on_internet_facing_is_always_p1():
    assert rank.priority(0.01, {"in_kev": True, "internet_facing": True}) == "P1"
    assert rank.priority(0.01, {"in_kev": True, "internet_facing": False}) == "P4"


def test_sla_and_scan_diff():
    f = {"host": "a", "cve": "CVE-1", "priority": "P1", "first_seen": "2026-12-01", "title": "t", "internet_facing": True,
         "role": "web-server", "kev_added": "2026-12-05"}
    s = workflow.sla(f, date(2026, 12, 10))
    assert s["overdue"] and s["due"] == "2026-12-08"
    g = dict(f, cve="CVE-2")
    d = workflow.compare_scans([f], [g])
    assert [x["cve"] for x in d["new"]] == ["CVE-2"] and [x["cve"] for x in d["fixed"]] == ["CVE-1"]
    kinds = {a["kind"] for a in workflow.alerts(d, [g], date(2026, 12, 1))}
    assert kinds == {"new P1 finding", "newly listed in KEV"}


def test_results_beat_cvss_on_held_out_customers():
    m = json.loads(open("results/metrics.json").read())["methods"]
    assert m["model"]["caught_in_top_pct"] > m["cvss"]["caught_in_top_pct"]
    assert m["model"]["auc"] >= m["epss"]["auc"]


@pytest.fixture(scope="module")
def client():
    from vulntriage.api import app
    return TestClient(app)


def test_api_requires_key(client):
    assert client.get("/health").status_code == 200
    assert client.get("/customers").status_code == 401
    assert client.get("/customers", headers={"X-API-Key": "wrong"}).status_code == 401


def test_api_findings_and_report(client):
    h = {"X-API-Key": "demo-key"}
    rows = client.get("/customers/C02/findings?top=5", headers=h).json()
    assert len(rows) == 5 and rows[0]["score"] >= rows[-1]["score"]
    assert client.get("/customers/C99/findings", headers=h).status_code == 404
    assert client.get("/customers/C02/findings?top=0", headers=h).status_code == 422
    assert "Fix these first" in client.get("/customers/C02/report", headers=h).json()["markdown"]


def test_api_triage_upload(client):
    h = {"X-API-Key": "demo-key"}
    scan = "CVE,Host\nCVE-2024-0001,fw-01\nbad,fw-01\n"
    r = client.post("/triage", headers=h, files={"scan": ("s.csv", scan), "assets": ("a.csv", ASSETS)})
    assert r.status_code == 200 and len(r.json()["rejected"]) == 1
    big = "x" * 2_000_100
    assert client.post("/triage", headers=h, files={"scan": ("s.csv", big), "assets": ("a.csv", ASSETS)}).status_code == 413
