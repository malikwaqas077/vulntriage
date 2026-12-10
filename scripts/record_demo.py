"""Record a captioned walkthrough. The mp4 stays out of this repo.

    python scripts/record_demo.py /path/to/VulnTriage_Demo_Waqas_Ahmad.mp4 [dashboard URL]
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import imageio_ffmpeg
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(sys.argv[1]).resolve()
URL = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8509/vulntriage/"
TMP = OUT.parent / "_video_tmp"
W, H = 1440, 900
M = json.loads((ROOT / "results" / "metrics.json").read_text(encoding="utf-8"))
MM = M["methods"]
C = json.loads((ROOT / "results" / "customers.json").read_text(encoding="utf-8"))[0]
TOP = sorted(C["open"], key=lambda f: -f["score"])[0]

OVERLAY_JS = """
([kind, title, sub]) => {
  let el = document.getElementById('tl-cap');
  if (!el) { el = document.createElement('div'); el.id = 'tl-cap'; document.body.appendChild(el); }
  if (kind === 'none') { el.style.display = 'none'; return; }
  if (kind === 'card') {
    el.style.cssText = 'display:flex;position:fixed;inset:0;z-index:2147483647;background:linear-gradient(160deg,#1c2430,#3d4f63);' +
      'color:#fff;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:60px;' +
      'font-family:Segoe UI,Arial,sans-serif;';
    el.innerHTML = '<div style="font-size:52px;font-weight:700;margin-bottom:22px">' + title + '</div>' +
                   '<div style="font-size:26px;line-height:1.45;max-width:1100px">' + sub + '</div>';
  } else {
    el.style.cssText = 'display:block;position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:2147483647;width:1180px;' +
      'background:rgba(22,28,36,.94);color:#fff;padding:16px 26px;border-radius:12px;' +
      'font-family:Segoe UI,Arial,sans-serif;box-shadow:0 8px 30px rgba(0,0,0,.35);';
    el.innerHTML = '<div style="font-size:15px;letter-spacing:.06em;text-transform:uppercase;color:#c5d0dc;margin-bottom:6px">' +
                   title + '</div><div style="font-size:22px;line-height:1.4">' + sub + '</div>';
  }
}
"""


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    if TMP.exists():
        shutil.rmtree(TMP)
    TMP.mkdir(parents=True)
    frames: list[tuple[Path, float]] = []

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="chrome", headless=True)
        except Exception:
            browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": W, "height": H})
        page.goto(URL)
        page.get_by_text("What came in").wait_for(timeout=120_000)
        page.wait_for_timeout(1500)

        def snap(kind, title="", sub="", hold=4.0):
            page.evaluate(OVERLAY_JS, [kind, title, sub])
            page.wait_for_timeout(250)
            path = TMP / f"frame_{len(frames):03d}.png"
            page.screenshot(path=str(path), full_page=False)
            frames.append((path, hold))

        def tab(name):
            page.get_by_role("tab", name=name).click()
            page.wait_for_timeout(1500)

        def scroll(y):
            page.evaluate("""(y) => { const m = document.querySelector('[data-testid="stMain"]') ||
                document.querySelector('section.main'); if (m && m.scrollHeight > m.clientHeight) m.scrollBy(0, y);
                else window.scrollBy(0, y); }""", y)
            page.wait_for_timeout(900)

        snap("card", "VulnTriage",
             "Which vulnerabilities should an SME fix first, and why?"
             "<br><br><span style='font-size:22px'>A demo by <b>Waqas Ahmad</b> for the De Montfort University × "
             "Redpalm Technology Services KTP (VMaaS Pro)<br><br>"
             "Synthetic customers and scans · real CISA KEV, FIRST EPSS and CVSS data</span>", 7.0)
        snap("bar", "1 · Ingest",
             f"A fictional dental group: {len(C['assets'])} hosts, {len(C['open'])} open findings in this week's scanner export. "
             "Rows are validated, duplicate ports merged, unknown hosts flagged.", 9.0)
        tab("2 · Threat intel")
        scroll(350)
        snap("bar", "2 · Enrich with real threat intelligence",
             "Each CVE is joined to CISA KEV, its EPSS probability and its CVSS vector. Plenty of CVSS 9s are rarely "
             "exploited, and some exploited flaws score only medium.", 11.0)
        tab("3 · Priority queue")
        snap("bar", "3 · What to fix first",
             f"Top of the queue: {TOP['cve']}, {TOP['title'][:60]}, on an internet-facing {TOP['role']}. "
             "Known exploited and reachable from the internet, so it is P1 with a 7-day SLA.", 10.0)
        scroll(520)
        snap("bar", "Every score is explained",
             "The bars are the three biggest pushes on this score, from a logistic model trained on other customers. "
             "An engineer can see why, and overrule it.", 10.0)
        tab("4 · Monitoring & SLA")
        snap("bar", "4 · Monitoring, SLAs and alerts",
             f"Compared with the last scan: {C['diff_counts']['fixed']} fixed, {C['diff_counts']['new']} new. Alerts fire on "
             "new P1s and on open CVEs that CISA has just added to KEV.", 10.0)
        tab("5 · Model vs CVSS")
        snap("bar", "5 · Measured on customers the model never saw",
             f"Fixing the top 10%: CVSS order catches {MM['cvss']['caught_in_top_pct']}% of exploited findings, EPSS "
             f"{MM['epss']['caught_in_top_pct']}%, VulnTriage {MM['model']['caught_in_top_pct']}%. The labels are synthetic, "
             "so this checks the pipeline, not real-world accuracy.", 13.0)
        tab("6 · Report")
        snap("bar", "6 · Automated customer report",
             "A per-customer report with what to fix, why and by when. A plain-English note for the owner comes "
             "from Claude, with an offline template.", 9.0)
        tab("7 · API")
        snap("bar", "7 · REST API",
             "FastAPI with API-key auth and an upload endpoint for new scans. CI runs tests, bandit and pip-audit, "
             "and builds the Docker image.", 9.0)
        snap("card", "github.com/malikwaqas077/vulntriage",
             "Python · scikit-learn · FastAPI · Streamlit · Docker · GitHub Actions · v0.1.0"
             "<br><br><span style='font-size:22px'>Live: waqas-thinkcentre-m91p.tail92ae0.ts.net/vulntriage"
             "<br><br>Waqas Ahmad · malikwaqas077@gmail.com</span>", 7.0)
        browser.close()

    list_path = TMP / "frames.txt"
    lines = []
    for path, dur in frames:
        lines.append(f"file '{path}'")
        lines.append(f"duration {dur:.2f}")
    lines.append(f"file '{frames[-1][0]}'")
    list_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    subprocess.run(
        [
            ffmpeg, "-y", "-loglevel", "error",
            "-f", "concat", "-safe", "0", "-i", str(list_path),
            "-vf", f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2",
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "30",
            "-crf", "28", "-preset", "medium", "-movflags", "+faststart",
            str(OUT),
        ],
        check=True,
    )
    shutil.rmtree(TMP, ignore_errors=True)
    print("wrote", OUT, OUT.stat().st_size // 1024, "KB")


if __name__ == "__main__":
    main()
