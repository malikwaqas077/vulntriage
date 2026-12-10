# VulnTriage

**A small, honest prototype of AI-assisted vulnerability prioritisation for a managed security provider.**
Built by Waqas Ahmad as a self-initiated demo for the De Montfort University × Redpalm Technology Services
KTP (AI Research and Development Engineer, VMaaS Pro). It is not affiliated with or endorsed by either organisation.

**Live demo:** https://waqas-thinkcentre-m91p.tail92ae0.ts.net/vulntriage/  
**Walkthrough video (1:44):** https://github.com/malikwaqas077/vulntriage/releases/download/v0.1.0/VulnTriage_Demo_Waqas_Ahmad.mp4

[![CI](https://github.com/malikwaqas077/vulntriage/actions/workflows/ci.yml/badge.svg)](https://github.com/malikwaqas077/vulntriage/actions/workflows/ci.yml)

![Priority queue](docs/queue.png)

## The problem

An SME's weekly scan returns hundreds of findings and its provider can fix a small share each cycle. Sorting by
the scanner's CVSS-based Risk column spends that capacity on findings that are severe on paper but rarely
exploited, and misses medium-scored ones that attackers are using now, on internet-facing kit.

## What it does

1. **Ingest** a Nessus-style scanner CSV and the customer's asset list. Bad CVE ids are rejected row by row, the same CVE on several ports becomes one remediation item, and hosts missing from the asset list are flagged.
2. **Enrich** every CVE with real public threat intelligence: CISA KEV (known exploited, ransomware use), FIRST EPSS (probability of exploitation in 30 days) and the CVSS v3 vector (NVD API 2.0, else the CVE List V5 record).
3. **Rank** with a logistic regression over intel and host context (internet exposure, business criticality), and **explain** each score as its three largest per-feature contributions.
4. **Track** remediation SLAs (P1 7 days … P4 90), compare scans (new, fixed, still open) and raise **alerts**: a new P1, or an open CVE that CISA has just added to KEV.
5. **Report**: a per-customer Markdown report, and a plain-English note for the business owner (Claude, capped at 40 calls a day on the public demo, with an offline template fallback).
6. **Serve** it all from a FastAPI REST API with API-key auth (`/customers`, `/customers/{id}/findings`, `/alerts`, `/report`, `POST /triage`).

## Results

1026 findings on 150 hosts across 6 synthetic customers. Leave-two-customers-out, so every
score comes from a model that never saw that customer. Capacity = the top 10% of findings.

| Ordering | AUC | Exploited caught in top 10% | Share to fix to cover 80% |
|---|---|---|---|
| CVSS only | 0.817 | 39.6% | 38.3% |
| EPSS only | 0.914 | 55.6% | 21.5% |
| **VulnTriage (logistic)** | **0.947** | **62.5%** | **15.1%** |
| Gradient boosting (check) | 0.932 | 61.1% | 19.6% |

**Read this carefully.** The "exploited" label is synthetic and built from the same kinds of signal the model
uses, so the model is expected to do well. These numbers show that the pipeline and the evaluation work end to
end. They do not measure real-world accuracy. The boosted model is no better here, so the transparent model ranks the queue.

One check uses **real data only**: on the 395 sampled CVEs that have a CVSS v3 score (117 of them in KEV), telling
KEV-listed CVEs from the rest gives AUC 0.74 for CVSS and 0.909 for EPSS. EPSS already draws on
exploitation evidence, so this is a sanity check, not an independent result.

![Model vs CVSS](docs/model.png)

## Data

- `data/intel/`: a snapshot of 500 real CVEs (120 KEV CVEs (2018+), 80 non-KEV CVEs with EPSS > 0.1, 300 random non-KEV CVEs (2018+); seed 752). KEV catalogue 2026.12.09; model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z. CVSS v3 for 395 of them.
- `data/estates/`: six fictional SME customers, their asset lists, two scanner exports each (26 Nov and 10 Dec 2026), and `truth.csv`, which only the evaluation reads.
- `vulntriage/intel.py` has live fetchers for KEV, EPSS and NVD (`fetch_*`). The demo does not call them, so its numbers do not change from run to run.

## Security in the build

API-key check with a constant-time compare; an upload size cap; row-level input validation; https-only feed
fetchers; the model stored as plain JSON numbers rather than a pickle; secrets read from Streamlit secrets or the
environment and kept out of git; a non-root Docker user. CI runs pytest, **bandit** (static analysis) and
**pip-audit** (known CVEs in dependencies), then builds the container and smoke-tests the API inside it.

## Run it

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python scripts/build.py            # estates -> scanner CSVs -> ingest -> evaluate -> results/
pytest -q
streamlit run app.py               # dashboard
uvicorn vulntriage.api:app         # API, docs at http://localhost:8000/docs (key: demo-key, or set VULNTRIAGE_API_KEY)
docker build -t vulntriage . && docker run -p 8000:8000 vulntriage
```

## Limits, and what the KTP would do next

- **Synthetic estates.** CVEs are assigned to hosts at random, so a GitLab CVE can land on a printer. Real estates come from Redpalm's scanners.
- **No real outcomes.** The KTP would train on Redpalm's ticket, incident and remediation history, then test calibration and drift and run a time-split evaluation.
- **Connectors.** Qualys, Nessus/Tenable and Microsoft Defender APIs, asset discovery, de-duplication across tools, and push into the PSA or ticketing system.
- **Context the model lacks.** Compensating controls (WAF, segmentation, EDR), exploit availability (e.g. Exploit-DB, Metasploit), and SSVC-style decision trees for the cases engineers dispute.
- **Decision support.** An engineer confirms every P1.

## Licence

MIT for the code. The KEV, EPSS, NVD and CVE List data belong to their publishers (CISA, FIRST, NIST and the CVE Program) and keep their own terms.
