"""Console, JSON and HTML output, plus a simple security score."""
from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .parser import Resource
from .rules import RULES, Finding

COLORS = {"critical": "#b00020", "high": "#e65100", "medium": "#b7950b", "low": "#607d8b"}
WEIGHTS = {"critical": 25, "high": 10, "medium": 4, "low": 1}


def score(findings: list[Finding]) -> tuple[int, str]:
    """100 = no findings. Each finding subtracts by severity; floor at 0."""
    s = max(0, 100 - sum(WEIGHTS[f.severity] for f in findings))
    grade = "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"
    return s, grade


def to_console(resources: list[Resource], findings: list[Finding]) -> str:
    s, g = score(findings)
    counts = Counter(f.severity for f in findings)
    out = [f"Scanned {len(resources)} resources with {len(RULES)} rules",
           f"Findings: {len(findings)}  (" + ", ".join(f"{counts.get(k, 0)} {k}" for k in COLORS) + ")",
           f"Security score: {s}/100  grade {g}", ""]
    for f in findings:
        loc = f"{Path(f.file).name}:{f.line}"
        out.append(f"[{f.severity.upper():<8}] {f.rule:<26} {f.resource}  ({loc})")
        out.append(f"           {f.message}")
        out.append(f"           Fix: {f.fix}  [{f.reference}]")
    if not findings:
        out.append("No misconfigurations found.")
    return "\n".join(out)


def to_json(resources, findings) -> str:
    s, g = score(findings)
    return json.dumps({"resources": len(resources), "score": s, "grade": g,
                       "findings": [f.as_dict() for f in findings]}, indent=2)


def to_html(resources, findings, path) -> None:
    e = html.escape
    s, g = score(findings)
    counts = Counter(f.severity for f in findings)
    cards = "".join(f"<div class='card'><b style='color:{COLORS[k]}'>{counts.get(k, 0)}</b>{k}</div>" for k in COLORS)
    rows = "".join(
        f"<tr><td><span class='sev' style='background:{COLORS[f.severity]}'>{f.severity}</span></td>"
        f"<td><code>{e(f.resource)}</code><br><small>{e(Path(f.file).name)}:{f.line}</small></td>"
        f"<td>{e(f.message)}<div class='fix'>Fix: {e(f.fix)}</div></td><td><small>{e(f.reference)}</small></td></tr>"
        for f in findings) or "<tr><td colspan=4>No misconfigurations found.</td></tr>"
    ring = "#2e7d32" if s >= 75 else "#e65100" if s >= 40 else "#b00020"
    Path(path).write_text(f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Cloud misconfiguration report</title>
<style>body{{font-family:system-ui,sans-serif;margin:32px auto;max-width:1100px;color:#222;padding:0 16px}}
table{{border-collapse:collapse;width:100%}}td,th{{padding:8px 10px;border-bottom:1px solid #e3e3e3;text-align:left;vertical-align:top;font-size:14px}}
th{{font-size:12px;text-transform:uppercase;color:#666}}.sev{{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px}}
.top{{display:flex;gap:28px;align-items:center;margin:18px 0 26px}}.score{{width:110px;height:110px;border-radius:50%;border:8px solid {ring};
display:grid;place-items:center;text-align:center;font-size:30px;font-weight:700}}.score small{{display:block;font-size:13px;color:#666;font-weight:400}}
.cards{{display:flex;gap:12px}}.card{{border:1px solid #ddd;border-radius:8px;padding:10px 18px;text-transform:capitalize}}
.card b{{display:block;font-size:26px}}.fix{{color:#2e7d32;margin-top:4px;font-size:13px}}code{{font-size:13px}}</style></head><body>
<h1>Cloud misconfiguration report</h1>
<p>{len(resources)} Terraform resources scanned with {len(RULES)} rules · {datetime.now():%Y-%m-%d %H:%M}</p>
<div class="top"><div class="score">{s}<small>grade {g}</small></div><div class="cards">{cards}</div></div>
<table><tr><th>Severity</th><th>Resource</th><th>Issue and fix</th><th>Reference</th></tr>{rows}</table></body></html>""",
        encoding="utf-8")
