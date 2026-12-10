"""Click through every tab, fail on any Streamlit exception, save screenshots into docs/."""
from __future__ import annotations

import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8599"
OUT = ROOT / "docs"
TABS = [("1 · Ingest", "ingest.png"), ("2 · Threat intel", "intel.png"), ("3 · Priority queue", "queue.png"),
        ("4 · Monitoring & SLA", "monitoring.png"), ("5 · Model vs CVSS", "model.png"), ("6 · Report", "report.png"),
        ("7 · API", "api.png"), ("8 · Limits", "limits.png")]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    errors = []
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="chrome", headless=True)
        except Exception:
            browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(URL)
        page.get_by_text("What came in").wait_for(timeout=120_000)
        page.wait_for_timeout(1500)
        for name, png in TABS:
            page.get_by_role("tab", name=name).click()
            page.wait_for_timeout(1500)
            if name.startswith("6"):
                page.get_by_role("button", name="Draft plain-English note").click()
                page.wait_for_timeout(2500)
            if page.locator('[data-testid="stException"]').count():
                errors.append(name)
            page.screenshot(path=str(OUT / png))
        browser.close()
    print("errors:", errors or "none")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
