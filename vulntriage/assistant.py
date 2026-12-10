"""Plain-English note for a customer's non-technical owner.

Uses Claude when ANTHROPIC_API_KEY is set (Streamlit secrets or environment), capped per day
for the public demo; otherwise a deterministic template, so it works offline. The model is
given only the ranked findings and told not to add facts.
"""
from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

MODEL = "claude-opus-5-5"
DAILY_LIMIT = int(os.environ.get("VULNTRIAGE_DAILY_CLAUDE_LIMIT", "40"))
_COUNTER = Path(os.environ.get("VULNTRIAGE_COUNTER", Path(__file__).resolve().parents[1] / "results" / ".claude_calls.json"))


def _take_quota() -> bool:
    today = date.today().isoformat()
    try:
        data = json.loads(_COUNTER.read_text())
    except Exception:
        data = {}
    n = data.get(today, 0)
    if n >= DAILY_LIMIT:
        return False
    _COUNTER.parent.mkdir(parents=True, exist_ok=True)
    _COUNTER.write_text(json.dumps({today: n + 1}))
    return True


def claude_available() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))


def template_note(c: dict) -> str:
    top = sorted(c["open"], key=lambda f: -f["score"])[:3]
    lines = [f"Hello {c['name'].replace(' (fictional)', '')} team,", "",
             f"This week's scan found {len(c['open'])} open security issues. Most can wait for routine patching. "
             f"These {len(top)} should be fixed first:", ""]
    for i, f in enumerate(top, 1):
        reasons = [e["label"] for e in f["explain"] if e["direction"] == "raises"][:2]
        lines.append(f"{i}. {f['host']} ({f['role'].replace('-', ' ')}): {f['title']}. "
                     f"Why: {' and '.join(reasons) or 'higher than usual risk'}. Target date {f['sla']['due']}.")
    lines += ["", f"Since the last scan {c['diff_counts']['fixed']} issues were fixed. Thank you.", "",
              "Redpalm service desk (demo)"]
    return "\n".join(lines)


def owner_note(c: dict) -> tuple[str, str]:
    """Returns (text, engine) where engine is 'claude' or 'template'."""
    fallback = template_note(c)
    if not claude_available() or not _take_quota():
        return fallback, "template"
    try:
        import anthropic

        top = sorted(c["open"], key=lambda f: -f["score"])[:5]
        ctx = {"customer": c["name"], "open_findings": len(c["open"]), "fixed_since_last_scan": c["diff_counts"]["fixed"],
               "alerts": c["alerts"][:5],
               "top": [{k: f[k] for k in ("host", "role", "cve", "title", "priority", "internet_facing")} |
                       {"due": f["sla"]["due"], "reasons": [e["label"] for e in f["explain"] if e["direction"] == "raises"]}
                       for f in top]}
        msg = anthropic.Anthropic().messages.create(
            model=MODEL, max_tokens=3000,
            system=("You write a short weekly security note from a managed IT provider to a small business owner "
                    "with no security background. Use only the facts in the JSON. Plain text, no markdown, under "
                    "180 words. Say what to fix first and why in everyday words, give the target dates, and do not "
                    "invent vulnerabilities, numbers or advice. Sign off as 'Redpalm service desk (demo)'."),
            messages=[{"role": "user", "content": json.dumps(ctx, default=str)}],
        )
        text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text").strip()
        if msg.stop_reason != "end_turn" or not text:
            return fallback, "template"  # never show a cut-off note
        return text, "claude"
    except Exception:
        return fallback, "template"
