#!/usr/bin/env python3
"""Standalone WAScope baseline ranker (simple weighted scoring) with HTML report.

Writes a ranking CSV, an access-control review CSV, a plain-text report and a
self-contained, readable HTML report (inline CSS/JS, no network, no CDN).
Use --no-html to skip the HTML report.

Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import csv
import html
import math
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

CATEGORY_NAMES = [
    "Login and authentication data",
    "Financial information",
    "Personal information (PII)",
]
ACCESS_CONTROL_CATEGORY = "Account / resource identifiers (access-control review)"

# The same field-name classification rules as the supplied AHP-TOPSIS script.
FINANCIAL_RE = re.compile(
    r"bank|iban|routing_number|account_number|card_number|credit_card|debit_card|"
    r"payment|billing|transaction|wallet|salary|invoice|cvv|cvc|pan|financial|tax", re.I
)
IDENTIFIER_RE = re.compile(
    r"(?:^|[._-])(?:user|account|customer|owner|member|profile|resource)[._-]?(?:id|uuid|key)(?:$|[._-])|"
    r"^(?:account_id|user_id|customer_id|owner_id|member_id|profile_id|resource_id)$", re.I
)
LOGIN_RE = re.compile(
    r"password|passwd|passcode|(?:^|[._-])pass(?:$|[._-])|(?:^|[._-])pwd(?:$|[._-])|username|user_name|"
    r"(?:^|[._-])user(?:$|[._-])|login|auth|access_token|refresh_token|auth_token|captcha_token|"
    r"client_token|client_secret|session|(?:^|[._-])sid(?:$|[._-])|api_key|authorization|credential|secret|jwt", re.I
)
PII_RE = re.compile(
    r"email|e_mail|phone|mobile|telephone|(?:^|[._-])tel(?:$|[._-])|address|street|postal|"
    r"first_name|last_name|full_name|person_name|birth|(?:^|[._-])dob(?:$|[._-])|"
    r"national_id|identity_number|passport|gender|(?:^|[._-])sex(?:$|[._-])|nationality|education|student_name", re.I
)
LOGIN_CONTEXT_RE = re.compile(r"login|log-in|sign[_-]?in|auth(?:entication)?", re.I)

REMEDIATION = {
    "Login and authentication data": {
        "issue": "Login / authentication response contains credential-like field names",
        "action": (
            "Review the actual response. Do not return passwords, password hashes, client secrets, "
            "session secrets or reusable authentication tokens. Revoke or rotate any confirmed "
            "exposed tokens, enforce server-side authorization, and use Secure, HttpOnly and an "
            "appropriate SameSite policy for session cookies."
        ),
        "verification": (
            "Inspect the redacted response, check token scope and expiry, and test with separate "
            "authorized test accounts. Confirm that only the requesting user's permitted data is returned."
        ),
    },
    "Financial information": {
        "issue": "Financial or payment-related response data may be exposed",
        "action": (
            "Return only the payment metadata required by the client. Mask or tokenize account/card "
            "identifiers, never return CVV/CVC or payment secrets, and enforce object-level authorization "
            "for every payment or billing record."
        ),
        "verification": (
            "Use test data to verify that sensitive payment values are masked or tokenized and that "
            "one test account cannot retrieve another account's payment records."
        ),
    },
    "Personal information (PII)": {
        "issue": "Personal or contact information may be overexposed in API responses",
        "action": (
            "Apply response-field allowlists and data minimisation. Remove personal fields not needed "
            "by the client, mask contact/identity values where possible, and enforce record-level authorization."
        ),
        "verification": (
            "Check whether each returned personal field is necessary. Use two controlled test accounts "
            "to verify that profile and contact data cannot be retrieved across users."
        ),
    },
}

# Transparent baseline category ratings, not AHP-derived weights.
CATEGORY_SENSITIVITY = {
    "Login and authentication data": 5.0,
    "Financial information": 4.0,
    "Personal information (PII)": 3.0,
}


def as_int(value: Any) -> int:
    try:
        return max(0, int(float(value or 0)))
    except (TypeError, ValueError):
        return 0


def is_private_host(host: str) -> bool:
    h = host.lower().strip()
    if h in {"localhost", "127.0.0.1", "::1"} or h.endswith(".localhost"):
        return True
    parts = h.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        a, b, c, d = [int(x) for x in parts]
        if all(0 <= x <= 255 for x in (a, b, c, d)):
            return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
    return False


def asset_score(endpoint: str) -> float:
    p = endpoint.lower()
    if any(x in p for x in ("login", "auth", "session", "token", "payment", "billing", "account", "profile", "user")):
        return 5.0
    if any(x in p for x in ("static", "assets", ".js", ".css", "manifest", "favicon")):
        return 1.5
    if "/api/" in p or "/rest/" in p:
        return 3.5
    return 2.5


def classify_field(field_name: str, endpoint: str) -> str | None:
    raw = field_name.lower().strip()
    parts = [p for p in re.split(r"[.\[\]/]+", raw) if p and not p.isdigit()]
    leaf = parts[-1] if parts else raw
    login_context = bool(LOGIN_CONTEXT_RE.search(endpoint))
    if FINANCIAL_RE.search(leaf):
        return "Financial information"
    if IDENTIFIER_RE.search(leaf) or IDENTIFIER_RE.search(raw):
        return ACCESS_CONTROL_CATEGORY
    if LOGIN_RE.search(leaf) or LOGIN_RE.search(raw):
        return "Login and authentication data"
    if "email" in leaf and login_context:
        return "Login and authentication data"
    if PII_RE.search(leaf):
        return "Personal information (PII)"
    return None


def normalise_old_category(value: str) -> str | None:
    v = value.strip().lower()
    if v in {"login credentials", "login and authentication data", "credential", "credentials"}:
        return "Login and authentication data"
    if v in {"personal information (pii)", "personal information", "pii"}:
        return "Personal information (PII)"
    if v in {"financial information", "financial"}:
        return "Financial information"
    if v == ACCESS_CONTROL_CATEGORY.lower():
        return ACCESS_CONTROL_CATEGORY
    return None


def load_findings(input_path: Path, host_filter: str | None, include_request: bool):
    grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    access: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    field_seen: set[tuple[Any, ...]] = set()
    with input_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        required = {"host", "method", "endpoint", "evidence_source", "category", "field_name"}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError("Input missing columns: " + ", ".join(sorted(missing)))
        for row in reader:
            host = str(row.get("host", "")).strip().lower()
            if not host or (host_filter and host != host_filter.lower()):
                continue
            method = str(row.get("method", "")).upper().strip()
            endpoint = str(row.get("endpoint", "")).strip() or "(unknown endpoint)"
            source = str(row.get("evidence_source", "")).strip()
            field = str(row.get("field_name", "")).strip()
            if not field:
                continue
            request_side = any(s in source.lower() for s in ("request", "parameter", "path indicator"))
            if request_side and not include_request:
                continue
            category = classify_field(field, endpoint) or normalise_old_category(str(row.get("category", "")))
            if category is None:
                continue
            key = (host, method, endpoint, category)
            bucket = access if category == ACCESS_CONTROL_CATEGORY else grouped
            item = bucket.setdefault(key, {
                "host": host, "method": method, "endpoint": endpoint, "category": category,
                "fields": set(), "captured_rows": 0, "replay_rows": 0,
                "request_rows": 0, "evidence_sources": set(), "match_counts": 0,
            })
            row_key = (key, field.lower(), source.lower(), str(row.get("wascope_response_match_count", "")))
            if row_key not in field_seen:
                field_seen.add(row_key)
                item["fields"].add(field)
                item["evidence_sources"].add(source)
                if request_side:
                    item["request_rows"] += 1
                elif "replay" in source.lower():
                    item["replay_rows"] += 1
                else:
                    item["captured_rows"] += 1
            item["match_counts"] += as_int(row.get("wascope_response_match_count", 0))
    return list(grouped.values()), list(access.values())


def criterion_scores(item: dict[str, Any]) -> dict[str, float]:
    total_rows = item["captured_rows"] + item["replay_rows"]
    repeatability = min(5.0, 1.0 + math.log2(max(1, total_rows)))
    return {
        "data_sensitivity": CATEGORY_SENSITIVITY[item["category"]],
        "evidence_strength": 5.0 if item["replay_rows"] else (3.0 if item["captured_rows"] else 1.0),
        "repeatability": repeatability,
        "endpoint_exposure": 1.0 if is_private_host(item["host"]) else 4.0,
        "distinct_sensitive_fields": float(min(5, max(1, len(item["fields"])))),
        "asset_criticality": asset_score(item["endpoint"]),
    }


def severity_score(item: dict[str, Any], scores: dict[str, float]) -> tuple[float, dict[str, float], str]:
    """Custom severity rubric; deliberately not represented as a CVSS score."""
    category_base = {"Login and authentication data": 60.0, "Financial information": 48.0,
                     "Personal information (PII)": 36.0}[item["category"]]
    evidence_bonus = 12.0 if item["replay_rows"] else (6.0 if item["captured_rows"] else 0.0)
    repeatability_bonus = ((scores["repeatability"] - 1.0) / 4.0) * 8.0
    exposure_bonus = 10.0 if scores["endpoint_exposure"] >= 4.0 else 0.0
    asset_bonus = max(0.0, min(5.0, ((scores["asset_criticality"] - 1.0) / 4.0) * 5.0))
    fields_bonus = min(5.0, max(0.0, (len(item["fields"]) - 1) * 1.25))
    components = {
        "category_base_points": category_base,
        "evidence_bonus": evidence_bonus,
        "repeatability_bonus": repeatability_bonus,
        "exposure_bonus": exposure_bonus,
        "asset_criticality_bonus": asset_bonus,
        "distinct_fields_bonus": fields_bonus,
    }
    total = min(100.0, sum(components.values()))
    label = "Critical" if total >= 85 else "High" if total >= 70 else "Medium" if total >= 50 else "Low"
    return total, components, label


def simple_weight_score(scores: dict[str, float]) -> tuple[float, dict[str, float]]:
    """Fixed-weight sum on 1-5 criterion ratings, scaled to 0-100."""
    weights = {
        "data_sensitivity": 0.30,
        "evidence_strength": 0.25,
        "repeatability": 0.15,
        "endpoint_exposure": 0.10,
        "distinct_sensitive_fields": 0.10,
        "asset_criticality": 0.10,
    }
    total = sum(scores[name] * weight for name, weight in weights.items())
    return (total / 5.0) * 100.0, weights


def write_csv(path: Path, rows: list[dict[str, Any]], columns: list[str]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            clean = {}
            for col in columns:
                value = row.get(col, "")
                if isinstance(value, (set, list, tuple)):
                    value = "; ".join(str(x) for x in sorted(value, key=str.lower))
                elif isinstance(value, float):
                    value = f"{value:.4f}"
                clean[col] = value
            writer.writerow(clean)


def write_access_review(output: Path, access_rows: list[dict[str, Any]]) -> None:
    rows = []
    for item in access_rows:
        rows.append({
            "host": item["host"], "method": item["method"], "endpoint": item["endpoint"],
            "identifier_fields": item["fields"], "evidence_sources": item["evidence_sources"],
            "review_action": "Use two authorized test accounts. Check whether changing an object identifier returns another user's record.",
            "status": "Identifier indicator only; broken access control is not established by the field name alone.",
        })
    columns = ["host", "method", "endpoint", "identifier_fields", "evidence_sources", "review_action", "status"]
    write_csv(output / "access_control_review.csv", rows, columns)


# ---------------------------------------------------------------------------
# HTML REPORT
# Self-contained (inline CSS + a little inline JS, no external resources).
# All dynamic values are escaped with html.escape().
# ---------------------------------------------------------------------------
HTML_CSS = """
:root{
  --bg:#f5f7fa;--panel:#ffffff;--text:#1d2733;--muted:#5b6b7c;--line:#dde3ea;
  --accent:#2457d6;--accent-soft:#e8eefc;
  --crit:#8e1b3a;--crit-bg:#fbe6ec;
  --high:#c0392b;--high-bg:#fdecea;--med:#b9770e;--med-bg:#fff4e0;--low:#2e7d4f;--low-bg:#e6f4ea;
  --chip:#eef1f5;--code:#f0f3f7;--shadow:0 1px 3px rgba(20,30,50,.08);
}
@media (prefers-color-scheme: dark){
  :root{
    --bg:#0f141a;--panel:#171e26;--text:#e6ebf1;--muted:#9aa8b8;--line:#2a3441;
    --accent:#6f9bff;--accent-soft:#1c2a4a;
    --crit:#ff8aa6;--crit-bg:#3d1826;
    --high:#ff7b6b;--high-bg:#3a1d1b;--med:#f0b04a;--med-bg:#3a2d14;--low:#5fcf8b;--low-bg:#173326;
    --chip:#222c38;--code:#1e2731;--shadow:none;
  }
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);
  font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent)}
header.top{background:var(--panel);border-bottom:1px solid var(--line);padding:22px 0}
.wrap{max-width:1180px;margin:0 auto;padding:0 20px}
h1{margin:0 0 4px;font-size:24px}
h2{margin:0 0 14px;font-size:19px}
h3{margin:0 0 8px;font-size:16px}
.sub{color:var(--muted);font-size:13px}
nav.toc{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:12px;font-size:14px}
section{margin:28px 0}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px;box-shadow:var(--shadow)}
.banner{border-left:4px solid var(--med);background:var(--med-bg);padding:12px 16px;border-radius:6px;font-size:14px}
.banner.warn{border-color:var(--high);background:var(--high-bg)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px;box-shadow:var(--shadow)}
.stat .n{font-size:28px;font-weight:700;line-height:1.1}
.stat .l{color:var(--muted);font-size:13px;margin-top:2px}
.dist{display:flex;height:22px;border-radius:6px;overflow:hidden;margin:8px 0 6px;background:var(--chip)}
.dist span{display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;color:#fff}
.dist .crit{background:var(--crit)}.dist .high{background:var(--high)}
.dist .med{background:var(--med)}.dist .low{background:var(--low)}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:13px;color:var(--muted)}
.cat{margin-bottom:16px}
.cat-head{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
.cat-head h3{margin:0}
.right{margin-left:auto;color:var(--muted);font-size:13px}
.kv{display:grid;grid-template-columns:170px 1fr;gap:6px 14px;font-size:14px;margin:10px 0}
.kv dt{color:var(--muted)}
.kv dd{margin:0}
.chip{display:inline-block;background:var(--chip);border:1px solid var(--line);border-radius:999px;
  padding:1px 9px;margin:2px 4px 2px 0;font-size:12.5px;font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;background:var(--code);padding:1px 5px;border-radius:4px;word-break:break-all}
.box{background:var(--code);border-radius:8px;padding:10px 14px;margin:8px 0;font-size:14px}
.box b{display:block;margin-bottom:2px;font-size:13px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.bar{background:var(--chip);border-radius:999px;height:8px;overflow:hidden;min-width:70px}
.bar span{display:block;height:100%;background:var(--accent);border-radius:999px}
.bar.crit span{background:var(--crit)}.bar.high span{background:var(--high)}
.bar.med span{background:var(--med)}.bar.low span{background:var(--low)}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600}
.pill.crit{background:var(--crit-bg);color:var(--crit)}
.pill.high{background:var(--high-bg);color:var(--high)}
.pill.med{background:var(--med-bg);color:var(--med)}
.pill.low{background:var(--low-bg);color:var(--low)}
.method{display:inline-block;background:var(--accent-soft);color:var(--accent);border-radius:4px;
  padding:0 6px;font-size:12px;font-weight:700;margin-right:4px}
.controls{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.controls input,.controls select,.controls button{padding:7px 10px;border:1px solid var(--line);border-radius:6px;
  background:var(--panel);color:var(--text);font-size:14px}
.controls input{min-width:240px}
.count{color:var(--muted);font-size:13px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
thead th{background:var(--code);font-size:12.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
tr.main{cursor:pointer}
tr.main:hover{background:var(--accent-soft)}
tr.main td:first-child::before{content:"\\25B8";display:inline-block;margin-right:6px;color:var(--muted);transition:transform .15s}
tr.main.open td:first-child::before{transform:rotate(90deg)}
tr.detail{display:none}
tr.detail td{background:var(--code);padding:14px 16px}
.score{white-space:nowrap}
.score .bar{margin-top:4px}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px;margin:8px 0 12px}
table.mini th,table.mini td{padding:5px 8px;font-size:13px;background:transparent}
table.mini td.num{text-align:right;white-space:nowrap}
table.mini tfoot td{font-weight:700;border-bottom:none}
ul.notes{margin:8px 0 0;padding-left:20px}
ul.notes li{margin:5px 0}
footer{color:var(--muted);font-size:12.5px;padding:10px 0 40px}
@media (max-width:700px){.kv{grid-template-columns:1fr}.right{margin-left:0}}
@media print{
  body{background:#fff;color:#000}.controls{display:none}
  tr.detail{display:table-row}.panel,.stat{box-shadow:none}
}
"""

HTML_JS = """
(function(){
  var q=document.getElementById('q'), cat=document.getElementById('cat'), lbl=document.getElementById('lbl'),
      cnt=document.getElementById('cnt'),
      rows=Array.prototype.slice.call(document.querySelectorAll('#rank tbody tr.main'));
  function apply(){
    var t=q.value.toLowerCase().trim(), c=cat.value, l=lbl.value, shown=0;
    rows.forEach(function(r){
      var ok=(!c||r.getAttribute('data-cat')===c)&&(!l||r.getAttribute('data-label')===l)&&
             (!t||r.getAttribute('data-text').indexOf(t)>-1);
      var d=r.nextElementSibling;
      r.style.display=ok?'':'none';
      if(!ok){d.style.display='none';r.classList.remove('open');}
      else if(r.classList.contains('open')){d.style.display='table-row';}
      if(ok)shown++;
    });
    cnt.textContent=shown+' of '+rows.length+' findings shown';
  }
  rows.forEach(function(r){
    r.addEventListener('click',function(){
      var d=r.nextElementSibling, open=r.classList.toggle('open');
      d.style.display=open?'table-row':'none';
    });
  });
  q.addEventListener('input',apply);
  cat.addEventListener('change',apply);
  lbl.addEventListener('change',apply);
  var ex=document.getElementById('expand');
  if(ex){ex.addEventListener('click',function(){
    var any=rows.some(function(r){return r.style.display!=='none'&&!r.classList.contains('open');});
    rows.forEach(function(r){
      if(r.style.display==='none')return;
      var d=r.nextElementSibling;
      if(any){r.classList.add('open');d.style.display='table-row';}
      else{r.classList.remove('open');d.style.display='none';}
    });
    ex.textContent=any?'Collapse all':'Expand all';
  });}
  apply();
})();
"""

CRIT_LABELS = {
    "data_sensitivity": "Data sensitivity",
    "evidence_strength": "Evidence strength",
    "repeatability": "Repeatability of indicators",
    "endpoint_exposure": "Endpoint exposure proxy",
    "distinct_sensitive_fields": "Distinct sensitive fields",
    "asset_criticality": "Asset criticality proxy",
}
SEVERITY_PARTS = [
    ("category_base_points", "Category base", 60.0),
    ("evidence_bonus", "Evidence (replay / captured)", 12.0),
    ("repeatability_bonus", "Repeatability", 8.0),
    ("exposure_bonus", "Public-host exposure proxy", 10.0),
    ("asset_criticality_bonus", "Asset criticality", 5.0),
    ("distinct_fields_bonus", "Distinct sensitive fields", 5.0),
]
LABEL_CLASS = {"Critical": "crit", "High": "high", "Medium": "med", "Low": "low"}


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _bar(pct: float, cls: str = "") -> str:
    pct = max(0.0, min(100.0, pct))
    return f'<div class="bar {cls}"><span style="width:{pct:.1f}%"></span></div>'


def _chips(fields: Any) -> str:
    return "".join(f'<span class="chip">{_e(f)}</span>' for f in sorted(fields, key=str.lower))


def _breakdown_html(item: dict[str, Any], mode: str) -> str:
    """Per-finding score breakdown table, specific to the scoring method."""
    extra = item["extra"]
    scores = item["criterion_scores"]
    if mode == "severity":
        rows = ""
        for key, label, max_pts in SEVERITY_PARTS:
            pts = float(extra.get(key, 0.0))
            rows += (f'<tr><td>{_e(label)}</td><td class="num">{pts:.1f} / {max_pts:g}</td>'
                     f'<td style="width:38%">{_bar(pts / max_pts * 100 if max_pts else 0)}</td></tr>')
        return ('<h3>Severity points</h3><table class="mini"><tbody>' + rows + "</tbody>"
                f'<tfoot><tr><td>Total (capped at 100)</td><td class="num">{item["score"]:.2f}</td><td></td></tr></tfoot></table>')
    weights = {k[len("weight_"):]: v for k, v in extra.items() if k.startswith("weight_")}
    rows = ""
    for key, label in CRIT_LABELS.items():
        rating = scores[key]
        weight = weights.get(key, 0.0)
        contrib = rating / 5.0 * weight * 100.0
        rows += (f'<tr><td>{_e(label)}</td><td class="num">{rating:.2f} / 5</td><td class="num">&times; {weight * 100:.0f}%</td>'
                 f'<td class="num">{contrib:.1f} / {weight * 100:.0f}</td></tr>')
    return ('<h3>Weighted contributions</h3><table class="mini"><thead><tr><th>Criterion</th><th>Rating</th>'
            "<th>Weight</th><th>Points</th></tr></thead><tbody>" + rows + "</tbody>"
            f'<tfoot><tr><td colspan="3">Total</td><td class="num">{item["score"]:.2f}</td></tr></tfoot></table>')


def _method_html(mode: str, ranked: list[dict[str, Any]]) -> str:
    if mode == "severity":
        rows = [
            ("Category base", "Login/authentication = 60; Financial = 48; PII = 36", "36&ndash;60"),
            ("Evidence", "Replay evidence +12; captured-only +6; no response rows +0", "12"),
            ("Repeatability", "Scaled by number of captured/replay rows", "8"),
            ("Exposure proxy", "Public (non-private) host +10", "10"),
            ("Asset criticality", "Based on endpoint path (login, payment, profile, API, static...)", "5"),
            ("Distinct fields", "+1.25 per additional distinct sensitive field", "5"),
        ]
        body = "".join(f"<tr><td>{a}</td><td>{b}</td><td>{c}</td></tr>" for a, b, c in rows)
        bands = ("Bands: <span class=\"pill crit\">Critical &ge; 85</span> <span class=\"pill high\">High &ge; 70</span> "
                 "<span class=\"pill med\">Medium &ge; 50</span> <span class=\"pill low\">Low &lt; 50</span>")
        return ('<p>Custom analyst-defined severity rubric (0&ndash;100). It is <b>not CVSS</b>.</p>'
                '<table><thead><tr><th>Component</th><th>Rule</th><th>Max points</th></tr></thead><tbody>'
                + body + f"</tbody></table><p>{bands}. Total is capped at 100.</p>")
    weights: dict[str, float] = {}
    if ranked:
        weights = {k[len("weight_"):]: v for k, v in ranked[0]["extra"].items() if k.startswith("weight_")}
    body = "".join(
        f"<tr><td>{_e(CRIT_LABELS.get(k, k))}</td><td>{v * 100:.0f}%</td>"
        f'<td style="width:40%">{_bar(v * 100 / 30 * 100)}</td></tr>' for k, v in weights.items()
    )
    bands = ('Bands: <span class="pill high">High &ge; 80</span> <span class="pill med">Medium &ge; 60</span> '
             '<span class="pill low">Low &lt; 60</span>')
    return ("<p>Direct fixed-weight sum. No AHP pairwise matrix and no TOPSIS distance calculation. Each criterion is "
            "rated 1&ndash;5; the weighted sum is divided by 5 and multiplied by 100.</p>"
            '<table><thead><tr><th>Criterion</th><th>Weight</th><th></th></tr></thead><tbody>'
            + body + f"</tbody></table><p>{bands}</p>")


def write_html_report(path: Path, args: argparse.Namespace, mode: str, title: str,
                      ranked: list[dict[str, Any]], access_rows: list[dict[str, Any]]) -> None:
    hosts = {x["host"] for x in ranked}
    endpoints = {(x["host"], x["method"], x["endpoint"]) for x in ranked}
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")
    label_order = ["Critical", "High", "Medium", "Low"] if mode == "severity" else ["High", "Medium", "Low"]
    label_counts = {lab: sum(1 for x in ranked if x["label"] == lab) for lab in label_order}
    total = max(1, len(ranked))

    out: list[str] = []
    out.append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
               "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
               f"<title>{_e(title)}</title><style>{HTML_CSS}</style></head><body>")
    out.append(
        '<header class="top"><div class="wrap">'
        f"<h1>{_e(title)}</h1>"
        f'<div class="sub">generated {_e(generated)} &middot; input: <code>{_e(args.input.name)}</code> '
        f"&middot; host filter: <code>{_e(args.host or 'all hosts')}</code></div>"
        '<nav class="toc"><a href="#summary">Summary</a><a href="#categories">By category</a>'
        '<a href="#findings">Ranked findings</a><a href="#access">Access-control review</a>'
        '<a href="#method">Scoring method</a><a href="#notes">Interpretation</a></nav>'
        '</div></header><main class="wrap">'
    )

    # Summary
    out.append('<section id="summary"><h2>Summary</h2>')
    out.append('<div class="banner">Every item is a <b>candidate indicator</b> based on field names, not a confirmed '
               "vulnerability. Verify each one against the real (redacted) response before reporting or fixing.</div><br>")
    if args.include_request_indicators:
        out.append('<div class="banner warn"><b>Request-side indicators are included</b> in this run (review-only). '
                   "Request parameters are not evidence that the API returned those values.</div><br>")
    stats = [(len(ranked), "Ranked findings"), (len(hosts), "Hosts"), (len(endpoints), "Unique endpoints"),
             (len(access_rows), "Access-control groups")]
    out.append('<div class="cards">' + "".join(
        f'<div class="stat"><div class="n">{n}</div><div class="l">{_e(l)}</div></div>' for n, l in stats) + "</div>")
    out.append('<div class="panel" style="margin-top:14px"><h3>Findings by priority band</h3><div class="dist">'
               + "".join(f'<span class="{LABEL_CLASS[lab]}" style="width:{label_counts[lab] / total * 100:.2f}%">'
                         f'{label_counts[lab] if label_counts[lab] else ""}</span>' for lab in label_order)
               + '</div><div class="legend">'
               + "".join(f'<span><span class="pill {LABEL_CLASS[lab]}">{lab}</span> {label_counts[lab]}</span>'
                         for lab in label_order)
               + "</div></div></section>")

    # By category
    out.append('<section id="categories"><h2>Findings by category</h2>')
    for category in CATEGORY_NAMES:
        items = [x for x in ranked if x["category"] == category]
        if not items:
            continue
        rem = REMEDIATION[category]
        fields = set().union(*(x["fields"] for x in items))
        eps = sorted({f"{x['method']} {x['endpoint']}" for x in items}, key=str.lower)
        captured = sum(x["captured_rows"] for x in items)
        replay = sum(x["replay_rows"] for x in items)
        top = max(items, key=lambda x: x["score"])
        tl_cls = LABEL_CLASS[top["label"]]
        out.append(
            '<div class="panel cat"><div class="cat-head">'
            f'<h3>{_e(category)}</h3><span class="pill {tl_cls}">top: {top["label"]} &middot; {top["score"]:.1f}</span>'
            f'<span class="right">{len(items)} finding(s)</span></div>'
            '<dl class="kv">'
            f'<dt>Fields observed</dt><dd>{_chips(fields)}</dd>'
            f'<dt>Scope</dt><dd>{len(eps)} endpoint(s) across {len({x["host"] for x in items})} host(s)</dd>'
            f'<dt>Response evidence</dt><dd>captured rows: <b>{captured}</b> &middot; replay rows: <b>{replay}</b></dd>'
            "</dl>"
            f'<div class="box"><b>Issue</b>{_e(rem["issue"])}</div>'
            f'<div class="box"><b>Recommended fix</b>{_e(rem["action"])}</div>'
            f'<div class="box"><b>How to verify</b>{_e(rem["verification"])}</div>'
            f"<details><summary>Affected endpoints ({len(eps)})</summary>"
            + "".join(f"<div><code>{_e(ep)}</code></div>" for ep in eps) + "</details></div>"
        )
    out.append("</section>")

    # Ranked findings
    present_cats = [c for c in CATEGORY_NAMES if any(x["category"] == c for x in ranked)]
    out.append('<section id="findings"><h2>Ranked findings</h2><div class="panel">')
    out.append('<div class="controls"><input id="q" type="search" placeholder="Filter by host, endpoint, field...">'
               '<select id="cat"><option value="">All categories</option>'
               + "".join(f'<option value="{_e(c)}">{_e(c)}</option>' for c in present_cats) + "</select>"
               '<select id="lbl"><option value="">All bands</option>'
               + "".join(f'<option value="{lab}">{lab}</option>' for lab in label_order) + "</select>"
               '<button id="expand" type="button">Expand all</button><span class="count" id="cnt"></span></div>')
    out.append('<div class="sub" style="margin-bottom:8px">Click a row for the score breakdown, criterion ratings, '
               "fix and verification steps.</div>")
    out.append('<div class="scroll"><table id="rank"><thead><tr><th>#</th><th>Score</th><th>Category</th><th>Host</th>'
               "<th>Endpoint</th><th>Fields to review</th><th>Evidence</th></tr></thead><tbody>")
    for x in ranked:
        rem = REMEDIATION[x["category"]]
        cls = LABEL_CLASS[x["label"]]
        text = " ".join([x["host"], x["method"], x["endpoint"], x["category"], " ".join(x["fields"])]).lower()
        crit_rows = "".join(
            f'<tr><td>{_e(lab)}</td><td class="num">{x["criterion_scores"][k]:.2f} / 5</td>'
            f'<td style="width:38%">{_bar(x["criterion_scores"][k] / 5 * 100)}</td></tr>'
            for k, lab in CRIT_LABELS.items())
        out.append(
            f'<tr class="main" data-cat="{_e(x["category"])}" data-label="{_e(x["label"])}" data-text="{_e(text)}">'
            f'<td>{x["priority_rank"]}</td>'
            f'<td class="score"><b>{x["score"]:.1f}</b> <span class="pill {cls}">{_e(x["label"])}</span>{_bar(x["score"], cls)}</td>'
            f'<td>{_e(x["category"])}</td><td>{_e(x["host"])}</td>'
            f'<td><span class="method">{_e(x["method"] or "?")}</span><code>{_e(x["endpoint"])}</code></td>'
            f'<td>{_chips(x["fields"])}</td>'
            f'<td>captured {x["captured_rows"]}<br>replay {x["replay_rows"]}</td></tr>'
            '<tr class="detail"><td colspan="7">'
            f'<div class="two"><div>{_breakdown_html(x, mode)}</div>'
            f'<div><h3>Criterion ratings (1&ndash;5)</h3><table class="mini"><tbody>{crit_rows}</tbody></table></div></div>'
            f'<div class="box"><b>Recommended fix</b>{_e(rem["action"])}</div>'
            f'<div class="box"><b>How to verify</b>{_e(rem["verification"])}</div>'
            f'<div class="sub">Evidence sources: {_e("; ".join(sorted(x["evidence_sources"], key=str.lower)) or "-")}'
            f' &middot; response match count sum: {x["match_counts"]}'
            f' &middot; request rows (review only): {x["request_rows"]}<br>'
            "Candidate field-name indicator only; verify actual response values and authorization before claiming a vulnerability."
            "</div></td></tr>"
        )
    out.append("</tbody></table></div></div></section>")

    # Access control
    out.append('<section id="access"><h2>Access-control review (identifiers)</h2><div class="panel">')
    out.append('<div class="sub" style="margin-bottom:10px">Identifier fields such as <code>user_id</code> or '
               "<code>account_id</code> are listed for manual object-level authorization testing. They are not scored "
               "and are not proof of broken access control.</div>")
    if access_rows:
        out.append('<div class="scroll"><table><thead><tr><th>Host</th><th>Endpoint</th><th>Identifier fields</th>'
                   "<th>Evidence sources</th></tr></thead><tbody>")
        for x in sorted(access_rows, key=lambda r: (r["host"], r["endpoint"])):
            out.append(
                f'<tr><td>{_e(x["host"])}</td>'
                f'<td><span class="method">{_e(x["method"] or "?")}</span><code>{_e(x["endpoint"])}</code></td>'
                f'<td>{_chips(x["fields"])}</td>'
                f'<td>{_e("; ".join(sorted(x["evidence_sources"], key=str.lower)))}</td></tr>')
        out.append("</tbody></table></div>")
        out.append('<div class="box"><b>Review action</b>Use two authorized test accounts. Check whether changing an '
                   "object identifier returns another user's record.</div>")
    else:
        out.append("<p>No identifier indicators found in this dataset.</p>")
    out.append("</div></section>")

    # Method + interpretation
    out.append('<section id="method"><h2>Scoring method</h2><div class="panel">' + _method_html(mode, ranked)
               + "</div></section>")
    out.append('<section id="notes"><h2>Important interpretation</h2><div class="panel"><ul class="notes">'
               "<li>These results rank candidate indicators, not confirmed vulnerabilities. A field name alone does not "
               "prove disclosure.</li>"
               "<li>Request-side parameters are excluded by default because a request containing a value does not prove "
               "the API returned it.</li>"
               "<li>Email is classified as login/authentication data only when the endpoint path indicates "
               "login/authentication; otherwise it is PII.</li>"
               "<li>Account/resource identifiers are kept separate for manual object-level authorization testing.</li>"
               "<li>Scores are heuristic and dataset-dependent. They are not exploit probabilities, CVSS scores, or "
               "empirical validation.</li>"
               "<li>Review redacted response values and test only systems you are authorized to assess.</li>"
               "</ul></div></section>")
    out.append(f"<footer>Generated on {_e(generated)}. No network access was used; values are derived from field names "
               "only.</footer>")
    out.append(f"</main><script>{HTML_JS}</script></body></html>")
    path.write_text("".join(out), encoding="utf-8")


def build(args: argparse.Namespace, mode: str) -> None:
    findings, access_rows = load_findings(args.input, args.host, args.include_request_indicators)
    if not findings:
        raise ValueError("No classifiable findings found. Check the input CSV/host filter; request-side indicators are excluded by default.")

    ranked = []
    for item in findings:
        scores = criterion_scores(item)
        if mode == "severity":
            final_score, components, label = severity_score(item, scores)
            extra = {**components, "severity_level": label}
        else:
            final_score, weights = simple_weight_score(scores)
            label = "High" if final_score >= 80 else "Medium" if final_score >= 60 else "Low"
            extra = {f"weight_{name}": weight for name, weight in weights.items()}
            extra["priority_band"] = label
        ranked.append({**item, "criterion_scores": scores, "score": final_score, "label": label, "extra": extra})

    ranked.sort(key=lambda x: (-x["score"], x["category"], x["host"], x["endpoint"]))
    for rank, item in enumerate(ranked, 1):
        item["priority_rank"] = rank

    args.output.mkdir(parents=True, exist_ok=True)
    detail_rows = []
    for item in ranked:
        rem = REMEDIATION[item["category"]]
        detail = {
            "priority_rank": item["priority_rank"], "score_0_100": item["score"],
            "priority_label": item["label"], "host": item["host"], "method": item["method"],
            "endpoint": item["endpoint"], "category": item["category"],
            "field_names_to_review": item["fields"], "evidence_sources": item["evidence_sources"],
            "captured_response_rows": item["captured_rows"], "replay_response_rows": item["replay_rows"],
            "request_rows_review_only": item["request_rows"], "response_match_count_sum": item["match_counts"],
            "issue": rem["issue"], "recommended_fix": rem["action"],
            "verification_steps": rem["verification"],
            "interpretation": "Candidate field-name indicator only; verify actual response values and authorization before claiming a vulnerability.",
        }
        detail.update(item["criterion_scores"])
        detail.update(item["extra"])
        detail_rows.append(detail)

    base_columns = [
        "priority_rank", "score_0_100", "priority_label", "host", "method", "endpoint", "category",
        "field_names_to_review", "evidence_sources", "captured_response_rows", "replay_response_rows",
        "request_rows_review_only", "response_match_count_sum", "data_sensitivity", "evidence_strength",
        "repeatability", "endpoint_exposure", "distinct_sensitive_fields", "asset_criticality",
    ]
    if mode == "severity":
        base_columns += ["category_base_points", "evidence_bonus", "repeatability_bonus", "exposure_bonus",
                         "asset_criticality_bonus", "distinct_fields_bonus", "severity_level"]
        csv_name = "severity_based_endpoint_ranking.csv"
        report_name = "severity_based_scoring_report.txt"
        title = "WAScope Severity-Based Scoring Report"
    else:
        base_columns += ["weight_data_sensitivity", "weight_evidence_strength", "weight_repeatability",
                         "weight_endpoint_exposure", "weight_distinct_sensitive_fields", "weight_asset_criticality",
                         "priority_band"]
        csv_name = "simple_weight_endpoint_ranking.csv"
        report_name = "simple_weight_scoring_report.txt"
        title = "WAScope Simple Weighted Scoring Report"
    base_columns += ["issue", "recommended_fix", "verification_steps", "interpretation"]
    write_csv(args.output / csv_name, detail_rows, base_columns)
    write_access_review(args.output, access_rows)

    lines = [
        title,
        "=" * 88,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Input CSV: {args.input}",
        f"Host filter: {args.host or 'ALL HOSTS'}",
        f"Ranked endpoint/category groups: {len(ranked)}",
        f"Separate access-control review groups: {len(access_rows)}",
        "Evidence basis: response-side field-name indicators only by default.",
        "",
        "RANKED FINDINGS",
        "-" * 88,
    ]
    for item in ranked:
        lines.append(
            f"{item['priority_rank']:>3}. {item['score']:6.2f}/100 [{item['label']}] "
            f"{item['category']} | {item['host']} | {item['method']} {item['endpoint']}"
        )
        lines.append(
            f"     Fields: {', '.join(sorted(item['fields'], key=str.lower))} | "
            f"captured={item['captured_rows']} | replay={item['replay_rows']}"
        )
    lines.extend(["", "SCORING METHOD", "-" * 88])
    if mode == "severity":
        lines.extend([
            "Custom analyst-defined severity rubric (0-100), not CVSS:",
            "  Category base: Login/authentication=60; Financial=48; PII=36.",
            "  Evidence: replay evidence +12; captured-only evidence +6; no response rows +0.",
            "  Repeatability: up to +8; public-host exposure proxy +10; asset criticality up to +5.",
            "  Distinct sensitive fields: up to +5. Total is capped at 100.",
            "  Bands: Critical >=85; High >=70; Medium >=50; Low <50.",
        ])
    else:
        lines.extend([
            "Direct weighted sum; no AHP pairwise matrix and no TOPSIS distance calculation.",
            "  Data sensitivity: 30%; Evidence strength: 25%; Repeatability: 15%.",
            "  Endpoint exposure: 10%; Distinct sensitive fields: 10%; Asset criticality: 10%.",
            "  Each criterion is rated on a 1-5 scale; weighted sum is divided by 5 and multiplied by 100.",
            "  Bands: High >=80; Medium >=60; Low <60.",
        ])
    lines.extend([
        "",
        "IMPORTANT INTERPRETATION",
        "-" * 88,
        "These results rank candidate indicators, not confirmed vulnerabilities. A field name alone does not prove disclosure.",
        "Request-side parameters are excluded by default because a request containing a value does not prove the API returned it.",
        "Email is classified as login/authentication data only when the endpoint path indicates login/authentication; otherwise it is PII.",
        "Account/resource identifiers are kept in access_control_review.csv for manual object-level authorization testing.",
        "Scores are heuristic and dataset-dependent. They are not exploit probabilities, CVSS scores, or empirical validation.",
        "Review redacted response values and test only systems you are authorized to assess.",
        "",
        f"Output folder: {args.output.resolve()}",
        f"Ranking CSV: {csv_name}",
        "Access-control CSV: access_control_review.csv",
        f"Text report: {report_name}",
    ])
    (args.output / report_name).write_text("\n".join(lines), encoding="utf-8")

    html_name = report_name.replace(".txt", ".html")
    if not args.no_html:
        write_html_report(args.output / html_name, args, mode, title, ranked, access_rows)

    print(f"{title} completed.")
    print(f"Ranked findings: {len(ranked)}")
    print(f"Access-control review groups: {len(access_rows)}")
    print(f"Ranking CSV: {args.output / csv_name}")
    print(f"Text report: {args.output / report_name}")
    if not args.no_html:
        print(f"HTML report (open in a browser): {args.output / html_name}")


def parse_args(mode: str) -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    default_input = script_dir / "wascope_leak_classification.csv"
    if not default_input.is_file():
        default_input = script_dir / "wascope_classification_output" / "wascope_leak_classification.csv"
    default_folder = "severity_scoring_results" if mode == "severity" else "simple_weight_scoring_results"
    parser = argparse.ArgumentParser(description=f"WAScope {mode} scoring baseline.")
    parser.add_argument("--input", type=Path, default=default_input, help="CSV produced by the WAScope leak classifier")
    parser.add_argument("--output", type=Path, default=script_dir / default_folder, help="Output folder")
    parser.add_argument("--host", default=None, help="Optional exact host filter")
    parser.add_argument("--include-request-indicators", action="store_true",
                        help="Include request-side field names for review; they are not proof of response leakage")
    parser.add_argument("--no-html", action="store_true",
                        help="Skip the HTML report (CSV and text outputs are still written)")
    args = parser.parse_args()
    args.input = args.input.expanduser().resolve()
    args.output = args.output.expanduser().resolve()
    if args.host:
        args.host = args.host.strip().lower()
    return args


if __name__ == "__main__":
    try:
        build(parse_args("weighted"), "weighted")
    except (OSError, ValueError, csv.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)