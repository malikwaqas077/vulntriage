"""VulnTriage dashboard. Synthetic SME estates, real public CVE intelligence."""
from __future__ import annotations

import json
import os
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
RES = ROOT / "results"

st.set_page_config(page_title="VulnTriage", page_icon="🛡️", layout="wide")

try:  # Streamlit secrets first, then the environment; never committed.
    if "ANTHROPIC_API_KEY" in st.secrets and not os.environ.get("ANTHROPIC_API_KEY"):
        os.environ["ANTHROPIC_API_KEY"] = st.secrets["ANTHROPIC_API_KEY"]
except Exception:
    pass

from vulntriage.assistant import owner_note  # noqa: E402

st.title("VulnTriage")
st.caption(
    "Self-initiated demonstrator for the De Montfort University × Redpalm Technology Services KTP "
    "(AI Research and Development Engineer, VMaaS Pro). The customers, hosts, scan results and the "
    "'exploited' labels are synthetic. CVE ids, CISA KEV, FIRST EPSS and CVSS v3 scores are real public data."
)

if not (RES / "customers.json").exists():
    st.error("No results yet. From the repo root run: python scripts/build.py")
    st.stop()

customers = json.loads((RES / "customers.json").read_text())
metrics = json.loads((RES / "metrics.json").read_text())
curves = json.loads((RES / "curves.json").read_text())
by_id = {c["id"]: c for c in customers}
cid = st.sidebar.selectbox("Customer", list(by_id), format_func=lambda k: f"{k} · {by_id[k]['name']}")
c = by_id[cid]
open_f = sorted(c["open"], key=lambda f: -f["score"])
st.sidebar.markdown(f"**Scan** {c['scan_date']}  \n**Previous** {c['prev_scan_date']}")
st.sidebar.caption(f"Intel snapshot: KEV catalogue {metrics['intel']['kev_catalog_version']}, "
                   f"EPSS {metrics['intel']['epss_header'].split('score_date:')[-1][:10]}")

k1, k2, k3, k4, k5 = st.columns(5)
k1.metric("Hosts", len(c["assets"]))
k2.metric("Open findings", len(open_f))
k3.metric("P1", sum(f["priority"] == "P1" for f in open_f))
k4.metric("Overdue", sum(f["sla"]["overdue"] for f in open_f))
k5.metric("Alerts", len(c["alerts"]))

tabs = st.tabs(["1 · Ingest", "2 · Threat intel", "3 · Priority queue", "4 · Monitoring & SLA",
                "5 · Model vs CVSS", "6 · Report", "7 · API", "8 · Limits"])

with tabs[0]:
    st.subheader("What came in")
    st.write("Each customer sends an asset list and a scanner export (Nessus-style CSV). Ingestion validates "
             "every row, rejects malformed CVE ids, merges the same CVE reported on several ports into one "
             "remediation item, and flags hosts that are scanned but missing from the asset list.")
    left, right = st.columns([1, 1])
    with left:
        st.markdown("**Asset list**")
        st.dataframe(pd.DataFrame(c["assets"]), hide_index=True, use_container_width=True, height=300)
    with right:
        st.markdown(f"**Latest scan** (`data/estates/{cid}/scan_{c['scan_date']}.csv`)")
        st.dataframe(pd.read_csv(ROOT / "data" / "estates" / cid / f"scan_{c['scan_date']}.csv").head(200),
                     hide_index=True, use_container_width=True, height=300)
    st.write(f"Rejected rows: {len(c['rejected'])}. Hosts not in the asset list: {len(c['unknown_hosts'])}.")

with tabs[1]:
    st.subheader("Enrichment from public threat intelligence")
    st.write("Every CVE is joined to three public sources: whether CISA lists it as exploited in the wild "
             "(KEV, including ransomware use), FIRST's EPSS probability of exploitation in the next 30 days, "
             "and its CVSS v3 base score and vector (NVD API 2.0, else the CVE List V5 record).")
    df = pd.DataFrame(open_f)
    a, b, cc = st.columns(3)
    a.metric("In CISA KEV", int(df["in_kev"].sum()))
    b.metric("EPSS ≥ 10%", int((df["epss"] >= 0.1).sum()))
    cc.metric("CVSS ≥ 9", int((df["cvss"].fillna(0) >= 9).sum()))
    chart = alt.Chart(df.assign(cvss=df["cvss"].fillna(0))).mark_circle(opacity=0.7).encode(
        x=alt.X("cvss:Q", title="CVSS v3 base score (0 = none published)"),
        y=alt.Y("epss:Q", title="EPSS probability", scale=alt.Scale(type="symlog", constant=0.001)),
        color=alt.Color("in_kev:N", title="In CISA KEV", scale=alt.Scale(domain=[True, False], range=["#c0392b", "#9aa5b1"])), tooltip=["cve", "title", "host", "cvss", "epss", "in_kev"]).properties(height=360)
    st.altair_chart(chart, use_container_width=True)
    st.caption("Many high-CVSS findings have a tiny chance of being exploited, and some exploited ones score "
               "only medium on CVSS. That gap is why a CVSS-sorted queue wastes engineer time.")
    kc = metrics["real_data_kev_check"]
    st.info(f"Real data only, {kc['n']} sampled CVEs with a CVSS score ({kc['kev']} in KEV): telling KEV-listed "
            f"CVEs apart, AUC for CVSS {kc['auc_cvss']}, for EPSS {kc['auc_epss']}. {kc['note']}")

with tabs[2]:
    st.subheader("What to fix first")
    pr = st.multiselect("Priority", ["P1", "P2", "P3", "P4"], default=["P1", "P2"])
    rows = [f for f in open_f if f["priority"] in pr]
    table = pd.DataFrame([{"#": i + 1, "priority": f["priority"], "score": f["score"], "host": f["host"], "role": f["role"],
                           "internet": f["internet_facing"], "cve": f["cve"], "issue": f["title"][:70],
                           "KEV": f["in_kev"], "EPSS": round(f["epss"], 3), "CVSS": f["cvss"], "due": f["sla"]["due"]}
                          for i, f in enumerate(rows)])
    st.dataframe(table, hide_index=True, use_container_width=True, height=320)
    if rows:
        pick = st.selectbox("Explain a finding", range(len(rows)), format_func=lambda i: f"#{i + 1} {rows[i]['cve']} on {rows[i]['host']}")
        f = rows[pick]
        left, right = st.columns([1, 1])
        with left:
            st.markdown(f"**{f['cve']}**: {f['title']}")
            st.write(f"Host `{f['host']}` ({f['role']}, {'internet-facing' if f['internet_facing'] else 'internal'}, "
                     f"criticality {f['criticality']}). Score {f['score']:.2f} → **{f['priority']}**, due {f['sla']['due']}.")
            st.write(f"KEV: {'yes' if f['in_kev'] else 'no'}{' (ransomware use)' if f['kev_ransomware'] else ''} · "
                     f"EPSS {f['epss']:.3f} (percentile {f['epss_percentile']:.2f}) · CVSS {f['cvss']} `{f['vector']}`")
            st.markdown(f"[NVD record](https://nvd.nist.gov/vuln/detail/{f['cve']})")
        with right:
            ex = pd.DataFrame(f["explain"])
            st.altair_chart(alt.Chart(ex).mark_bar().encode(
                x=alt.X("contribution:Q", title="contribution to log-odds"), y=alt.Y("label:N", sort="-x", title=None, axis=alt.Axis(labelLimit=280)),
                color=alt.condition("datum.contribution > 0", alt.value("#c0392b"), alt.value("#2e86c1"))).properties(height=160),
                use_container_width=True)
            st.caption("The three largest pushes on this score, from a logistic regression trained on other customers.")

with tabs[3]:
    st.subheader("Since the previous scan")
    d = c["diff_counts"]
    a, b, cc = st.columns(3)
    a.metric("Fixed", d["fixed"])
    b.metric("New", d["new"])
    cc.metric("Still open", d["still_open"])
    st.markdown("**Alerts**")
    st.dataframe(pd.DataFrame(c["alerts"] or [{"kind": "none"}]), hide_index=True, use_container_width=True)
    st.markdown("**Remediation SLAs** (P1 7 days, P2 30, P3 60, P4 90 from first seen)")
    sla = pd.DataFrame([{"priority": f["priority"], "state": "overdue" if f["sla"]["overdue"] else "within SLA"} for f in open_f])
    st.altair_chart(alt.Chart(sla).mark_bar().encode(x=alt.X("priority:N"), y="count()",
                    color=alt.Color("state:N", scale=alt.Scale(domain=["overdue", "within SLA"], range=["#c0392b", "#27ae60"]))
                    ).properties(height=260), use_container_width=True)

with tabs[4]:
    st.subheader("Does the ranking beat the scanner's own Risk column?")
    m = metrics["methods"]
    st.write(f"{metrics['findings']} findings on {metrics['hosts']} hosts across {metrics['customers']} customers. "
             f"{m['model']['exploited']} were marked as exploited by the synthetic ground truth. Every score here "
             f"comes from a model that never saw that customer ({metrics['evaluation']}).")
    names = {"cvss": "CVSS only", "epss": "EPSS only", "model": "VulnTriage (logistic)", "boosted": "Gradient boosting (check)"}
    st.dataframe(pd.DataFrame([{"method": names[k], "AUC": v["auc"], "exploited caught in top 10% (%)": v["caught_in_top_pct"],
                                "findings to fix to cover 80% (%)": v["fix_to_cover_80_share_pct"]} for k, v in m.items()]),
                 hide_index=True, use_container_width=True)
    long = pd.DataFrame([{"method": names[w], "fixed %": x, "exploited caught %": y}
                         for w, cv in curves.items() for x, y in zip(cv["fixed_pct"], cv["caught_pct"])])
    st.altair_chart(alt.Chart(long).mark_line().encode(x="fixed %:Q", y="exploited caught %:Q", color="method:N").properties(height=320),
                    use_container_width=True)
    st.markdown("**Model weights** (standardised features)")
    st.dataframe(pd.DataFrame(metrics["model_weights"]), hide_index=True, use_container_width=True)
    st.caption("The boosted model is not better here, so the transparent one ranks the queue. The label is synthetic: "
               "these numbers show the pipeline and evaluation work end to end, not real-world performance.")

with tabs[5]:
    st.subheader("Customer report")
    st.markdown(c["report_md"])
    st.download_button("Download report (Markdown)", c["report_md"], file_name=f"vulntriage_{cid}.md")
    st.markdown("---")
    st.markdown("**Note for the business owner**")
    if st.button("Draft plain-English note"):
        text, engine = owner_note(c)
        st.text_area("Draft", text, height=260)
        st.caption("Written by Claude from the ranked findings only." if engine == "claude"
                   else "Offline template (no API key or daily demo limit reached).")

with tabs[6]:
    st.subheader("REST API")
    st.write("The same pipeline is exposed as a FastAPI service so it can sit behind Redpalm's portal, PSA or "
             "ticketing tools. Run `uvicorn vulntriage.api:app` and open `/docs` for the OpenAPI schema.")
    st.code("""curl -H "X-API-Key: $KEY" http://localhost:8000/customers
curl -H "X-API-Key: $KEY" "http://localhost:8000/customers/C02/findings?top=5&priority=P1"
curl -H "X-API-Key: $KEY" http://localhost:8000/customers/C02/alerts
curl -H "X-API-Key: $KEY" -F scan=@scan.csv -F assets=@assets.csv http://localhost:8000/triage""", language="bash")
    st.markdown("Example response, `GET /customers/{id}/findings?top=1`:")
    f0 = open_f[0]
    st.json({k: f0[k] for k in ("host", "cve", "title", "priority", "score", "in_kev", "epss", "cvss", "explain", "sla")})
    st.write("Security in the build: API-key check with constant-time compare, upload size cap, row-level input "
             "validation, the model stored as plain JSON numbers (no pickle), and CI running bandit (static "
             "analysis) and pip-audit (dependency CVEs) on every push.")

with tabs[7]:
    st.subheader("What this is not")
    st.markdown("""
- **Synthetic estates.** The six customers, their hosts, which CVE sits on which host (assigned at random, so a GitLab CVE can land on a printer), scan dates and the "exploited" label are invented. The label mixes real intel signals with host context and noise, so a model that uses the same signals will do well. That proves the plumbing and the evaluation, not real-world accuracy.
- **Real intel, frozen.** KEV, EPSS and CVSS are a dated snapshot of 500 CVEs (see `data/intel/meta.json`). `vulntriage/intel.py` has live fetchers, but the demo does not call them.
- **Not a scanner.** It reads exports; it does not probe anything. Real VMaaS Pro work would add Qualys / Nessus / Defender API connectors, asset discovery, and de-duplication across tools.
- **No real outcomes yet.** With Redpalm's ticket and incident history the model would be trained on what actually happened to their customers, and tested for calibration and drift.
- **Decision support.** An engineer confirms every P1. Compensating controls (WAF, segmentation) are not modelled.
""")
