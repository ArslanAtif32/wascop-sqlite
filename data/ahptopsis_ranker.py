#!/usr/bin/env python3
"""WAScope remediation-first prioritisation using AHP + TOPSIS.

Purpose
-------
Convert the field-name indicators exported by wascope_leak_classifier.py into
an actionable remediation plan. Related fields are consolidated into issues,
for example: username/user/email/password/pass/token/session -> Login and
authentication data exposure.

Outputs
-------
* remediation_priority_report.html  <- clean, self-contained, readable report
* remediation_priority_report.txt   <- plain-text version of the same report
* endpoint_remediation_ranking.csv, remediation_priority_plan.csv,
  access_control_review.csv, ahp_category_weights.csv,
  ahp_criterion_weights.csv, ahp_consistency_and_matrices.json

IMPORTANT
---------
* Only response-side indicators are included by default. Request parameters
  such as email/password are not evidence that the API returned those values.
* Email is classified as a login identifier only on a login/authentication
  endpoint; elsewhere it is treated as PII.
* user_id/account_id/customer_id/owner_id are listed separately for access-
  control review. An identifier is not itself proof of broken access control.
* A field-name match is a candidate indicator, not a confirmed vulnerability.
* Renaming a parameter (e.g. changing `email` to `user`) is NOT a security fix.
  The recommendations focus on response minimisation, authorization, secret
  handling and validation.

Run
---
python ahp_topsis_remediation_ranker.py --input wascope_leak_classification.csv
python ahp_topsis_remediation_ranker.py --host cmitinterns.punjab.gov.pk
python ahp_topsis_remediation_ranker.py --include-request-indicators  # review-only
python ahp_topsis_remediation_ranker.py --no-html                     # skip HTML

Python 3.9+, standard library only. No network access and no DB writes.
The HTML report is a single self-contained file (inline CSS/JS, no CDN).
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import math
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# AHP LEVEL 1: category priority.
# Order: Login/authentication, Financial, Personal/PII.
# Judgment: login credentials are prioritised first because their compromise
# may enable account takeover; financial details are next; general PII follows.
# Saaty ratios: Login/Financial=2, Login/PII=3, Financial/PII=2.
# These are provisional analyst judgments, not expert-validated weights.
# ---------------------------------------------------------------------------
CATEGORY_NAMES = [
    "Login and authentication data",
    "Financial information",
    "Personal information (PII)",
]
CATEGORY_MATRIX = [
    [1,   2,   3],
    [1/2, 1,   2],
    [1/3, 1/2, 1],
]

# ---------------------------------------------------------------------------
# AHP LEVEL 2: endpoint remediation ranking criteria.
# Higher scores mean stronger evidence / higher remediation priority.
# ---------------------------------------------------------------------------
CRITERIA = [
    "Data sensitivity",
    "Evidence strength",
    "Repeatability of indicators",
    "Endpoint exposure proxy",
    "Distinct sensitive fields",
    "Asset criticality proxy",
]
CRITERIA_MATRIX = [
    [1,   2,   3,   4,   5,   3],
    [1/2, 1,   2,   3,   4,   2],
    [1/3, 1/2, 1,   2,   3,   2],
    [1/4, 1/3, 1/2, 1,   2,   1/2],
    [1/5, 1/4, 1/3, 1/2, 1,   1/3],
    [1/3, 1/2, 1/2, 2,   3,   1],
]
RANDOM_INDEX = {1: 0.0, 2: 0.0, 3: 0.58, 4: 0.90, 5: 1.12,
                6: 1.24, 7: 1.32, 8: 1.41, 9: 1.45, 10: 1.49}

ACCESS_CONTROL_CATEGORY = "Account / resource identifiers (access-control review)"

# Field-name patterns. These patterns classify names, not the values.
FINANCIAL_RE = re.compile(
    r"bank|iban|routing_number|account_number|card_number|credit_card|debit_card|"
    r"payment|billing|transaction|wallet|salary|invoice|cvv|cvc|pan|financial|tax",
    re.I,
)
IDENTIFIER_RE = re.compile(
    r"(?:^|[._-])(?:user|account|customer|owner|member|profile|resource)[._-]?(?:id|uuid|key)(?:$|[._-])|"
    r"^(?:account_id|user_id|customer_id|owner_id|member_id|profile_id|resource_id)$",
    re.I,
)
LOGIN_RE = re.compile(
    r"password|passwd|passcode|(?:^|[._-])pass(?:$|[._-])|(?:^|[._-])pwd(?:$|[._-])|username|user_name|(?:^|[._-])user(?:$|[._-])|"
    r"login|auth|access_token|refresh_token|auth_token|captcha_token|client_token|client_secret|"
    r"session|(?:^|[._-])sid(?:$|[._-])|api_key|authorization|credential|secret|jwt",
    re.I,
)
PII_RE = re.compile(
    r"email|e_mail|phone|mobile|telephone|(?:^|[._-])tel(?:$|[._-])|address|street|postal|"
    r"first_name|last_name|full_name|person_name|birth|(?:^|[._-])dob(?:$|[._-])|"
    r"national_id|identity_number|passport|gender|(?:^|[._-])sex(?:$|[._-])|"
    r"nationality|education|student_name",
    re.I,
)
LOGIN_CONTEXT_RE = re.compile(r"login|log-in|sign[_-]?in|auth(?:entication)?", re.I)

REMEDIATION = {
    "Login and authentication data": {
        "issue": "Login / authentication response exposes credential-like field names",
        "action": (
            "Review the login/authentication response. Never return passwords, password hashes, "
            "client secrets, session secrets or reusable authentication tokens to the browser "
            "unless a specific token is deliberately issued for that client. Stop echoing secrets, "
            "rotate/revoke any confirmed exposed tokens, enforce server-side authentication and "
            "authorization, and set session cookies Secure, HttpOnly and an appropriate SameSite policy."
        ),
        "verification": (
            "Inspect the actual redacted response; confirm no password/hash/secret is returned. "
            "Check token scope, expiry and cookie flags. Test unauthenticated and separate test "
            "accounts to ensure responses contain only the requesting user's permitted data."
        ),
        "field_examples": "user, username, email (on login endpoints), password, pass, passwd, pwd, token, session, sid, client_secret, captcha_token",
    },
    "Financial information": {
        "issue": "Financial or payment-related response data may be exposed",
        "action": (
            "Return only the minimum payment metadata required by the client. Do not expose full "
            "card numbers, CVV/CVC, bank details, payment secrets or internal transaction data. "
            "Use the payment provider's tokenisation, mask account/card identifiers, and enforce "
            "object-level authorization on every payment or billing record."
        ),
        "verification": (
            "Inspect actual response values using test data; verify card/bank values are masked or "
            "tokenised, CVV is never retained or returned, and one test account cannot retrieve "
            "another account's payment records."
        ),
        "field_examples": "bank_account, account_number, iban, card_number, payment_details, transaction, wallet, billing, cvv, cvc",
    },
    "Personal information (PII)": {
        "issue": "Personal or contact information may be overexposed in API responses",
        "action": (
            "Apply response-field allowlists and data minimisation. Remove personal fields not "
            "needed by the client, mask contact/identity values where possible, and apply "
            "record-level authorization before returning a person's profile."
        ),
        "verification": (
            "Check whether each returned personal field is necessary. Use two controlled test "
            "accounts to confirm profile, contact and identity data cannot be retrieved across users."
        ),
        "field_examples": "name, email (outside login context), phone, mobile, address, dob, birthdate, national_id, passport, gender",
    },
}


def ahp_weights(matrix: list[list[float]]) -> tuple[list[float], float, float, float]:
    n = len(matrix)
    if not n or any(len(row) != n for row in matrix):
        raise ValueError("AHP matrix must be square")
    for i in range(n):
        if not math.isclose(matrix[i][i], 1.0):
            raise ValueError("AHP diagonal values must be 1")
        for j in range(n):
            if matrix[i][j] <= 0 or not math.isclose(matrix[i][j] * matrix[j][i], 1.0, rel_tol=1e-8, abs_tol=1e-8):
                raise ValueError("AHP matrix must be positive and reciprocal")
    w = [1.0 / n] * n
    for _ in range(10000):
        prod = [sum(matrix[i][j] * w[j] for j in range(n)) for i in range(n)]
        total = sum(prod)
        new = [v / total for v in prod]
        if max(abs(new[i] - w[i]) for i in range(n)) < 1e-13:
            w = new
            break
        w = new
    aw = [sum(matrix[i][j] * w[j] for j in range(n)) for i in range(n)]
    lam = sum(aw[i] / w[i] for i in range(n)) / n
    ci = 0.0 if n <= 2 else max(0.0, (lam - n) / (n - 1))
    ri = RANDOM_INDEX.get(n, 0.0)
    cr = 0.0 if n <= 2 or not ri else ci / ri
    return w, lam, ci, cr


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
    # A dotted JSON path may include parent labels such as "payment-element".
    # Classify using the last non-array component first, otherwise a PII leaf
    # like "email" can be incorrectly labelled financial just because a parent
    # object is called "payment-element". Keep full-name checks for compound keys.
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
    # Legacy classifier categories are handled as a fallback by normalise_old_category.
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
    field_seen = set()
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
            # Deduplicate field list but count distinct evidence rows, including
            # repeat appearances in replay results.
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


def score_endpoint(item: dict[str, Any], category_weight: float, max_category_weight: float) -> dict[str, float]:
    total_rows = item["captured_rows"] + item["replay_rows"]
    repeatability = min(5.0, 1.0 + math.log2(max(1, total_rows)))
    return {
        "Data sensitivity": 1.0 + 4.0 * category_weight / max_category_weight,
        "Evidence strength": 5.0 if item["replay_rows"] else 3.0,
        "Repeatability of indicators": repeatability,
        "Endpoint exposure proxy": 1.0 if is_private_host(item["host"]) else 4.0,
        "Distinct sensitive fields": float(min(5, max(1, len(item["fields"])))),
        "Asset criticality proxy": asset_score(item["endpoint"]),
    }


def topsis(items: list[dict[str, Any]], weights: list[float]) -> list[dict[str, Any]]:
    if not items:
        return []
    raw = [[float(x["scores"][c]) for c in CRITERIA] for x in items]
    norms = [math.sqrt(sum(row[j] ** 2 for row in raw)) for j in range(len(CRITERIA))]
    norm = [[(raw[i][j] / norms[j] if norms[j] else 0.0) * weights[j] for j in range(len(CRITERIA))] for i in range(len(items))]
    best = [max(row[j] for row in norm) for j in range(len(CRITERIA))]
    worst = [min(row[j] for row in norm) for j in range(len(CRITERIA))]
    result = []
    for i, item in enumerate(items):
        d_best = math.sqrt(sum((norm[i][j] - best[j]) ** 2 for j in range(len(CRITERIA))))
        d_worst = math.sqrt(sum((norm[i][j] - worst[j]) ** 2 for j in range(len(CRITERIA))))
        closeness = d_worst / (d_best + d_worst) if d_best + d_worst else 0.0
        result.append({**item, "topsis_score": closeness * 100.0, "topsis_closeness": closeness})
    result.sort(key=lambda x: (-x["topsis_closeness"], x["category"], x["host"], x["endpoint"]))
    for i, x in enumerate(result, 1):
        x["priority_rank"] = i
    return result


def csv_write(path: Path, rows: list[dict[str, Any]], columns: list[str]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            clean = {}
            for c in columns:
                v = row.get(c, "")
                if isinstance(v, (set, list, tuple)):
                    v = "; ".join(str(z) for z in sorted(v, key=str.lower))
                elif isinstance(v, float):
                    v = f"{v:.4f}"
                clean[c] = v
            w.writerow(clean)


# ---------------------------------------------------------------------------
# HTML REPORT
# Self-contained (inline CSS + a little inline JS, no external resources).
# All dynamic values are escaped with html.escape().
# ---------------------------------------------------------------------------
HTML_CSS = """
:root{
  --bg:#f5f7fa;--panel:#ffffff;--text:#1d2733;--muted:#5b6b7c;--line:#dde3ea;
  --accent:#2457d6;--accent-soft:#e8eefc;
  --high:#c0392b;--high-bg:#fdecea;--med:#b9770e;--med-bg:#fff4e0;--low:#2e7d4f;--low-bg:#e6f4ea;
  --chip:#eef1f5;--code:#f0f3f7;--shadow:0 1px 3px rgba(20,30,50,.08);
}
@media (prefers-color-scheme: dark){
  :root{
    --bg:#0f141a;--panel:#171e26;--text:#e6ebf1;--muted:#9aa8b8;--line:#2a3441;
    --accent:#6f9bff;--accent-soft:#1c2a4a;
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
.cat{margin-bottom:16px}
.cat-head{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
.badge-num{background:var(--accent);color:#fff;width:30px;height:30px;border-radius:50%;
  display:inline-flex;align-items:center;justify-content:center;font-weight:700}
.cat-head h3{margin:0}
.weight{margin-left:auto;color:var(--muted);font-size:13px}
.kv{display:grid;grid-template-columns:190px 1fr;gap:6px 14px;font-size:14px;margin:10px 0}
.kv dt{color:var(--muted)}
.kv dd{margin:0}
.chip{display:inline-block;background:var(--chip);border:1px solid var(--line);border-radius:999px;
  padding:1px 9px;margin:2px 4px 2px 0;font-size:12.5px;font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
code,.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
code{background:var(--code);padding:1px 5px;border-radius:4px;word-break:break-all}
.box{background:var(--code);border-radius:8px;padding:10px 14px;margin:8px 0;font-size:14px}
.box b{display:block;margin-bottom:2px;font-size:13px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.bar{background:var(--chip);border-radius:999px;height:8px;overflow:hidden;min-width:70px}
.bar span{display:block;height:100%;background:var(--accent);border-radius:999px}
.bar.high span{background:var(--high)}.bar.med span{background:var(--med)}.bar.low span{background:var(--low)}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600}
.pill.high{background:var(--high-bg);color:var(--high)}
.pill.med{background:var(--med-bg);color:var(--med)}
.pill.low{background:var(--low-bg);color:var(--low)}
.pill.ok{background:var(--low-bg);color:var(--low)}
.pill.bad{background:var(--high-bg);color:var(--high)}
.method{display:inline-block;background:var(--accent-soft);color:var(--accent);border-radius:4px;
  padding:0 6px;font-size:12px;font-weight:700;margin-right:4px}
.controls{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.controls input,.controls select{padding:7px 10px;border:1px solid var(--line);border-radius:6px;
  background:var(--panel);color:var(--text);font-size:14px}
.controls input{min-width:240px}
.count{color:var(--muted);font-size:13px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
thead th{background:var(--code);position:sticky;top:0;font-size:12.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
tr.main{cursor:pointer}
tr.main:hover{background:var(--accent-soft)}
tr.main td:first-child::before{content:"\\25B8";display:inline-block;margin-right:6px;color:var(--muted);transition:transform .15s}
tr.main.open td:first-child::before{transform:rotate(90deg)}
tr.detail{display:none}
tr.detail td{background:var(--code);padding:14px 16px}
.score{white-space:nowrap}
.score .bar{margin-top:4px}
.crit{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:6px 18px;margin:8px 0 12px}
.crit div{font-size:13px}
.crit .bar{margin-top:3px}
table.matrix th,table.matrix td{text-align:center;padding:5px 8px;font-size:13px}
table.matrix th:first-child{text-align:left}
details>summary{cursor:pointer;color:var(--accent);margin:8px 0}
ul.notes{margin:8px 0 0;padding-left:20px}
ul.notes li{margin:5px 0}
footer{color:var(--muted);font-size:12.5px;padding:10px 0 40px}
@media (max-width:700px){.kv{grid-template-columns:1fr}.weight{margin-left:0}}
@media print{
  body{background:#fff;color:#000}.controls{display:none}
  tr.detail{display:table-row}.panel,.stat{box-shadow:none}
  thead th{position:static}
}
"""

HTML_JS = """
(function(){
  var q=document.getElementById('q'), cat=document.getElementById('cat'),
      cnt=document.getElementById('cnt'),
      rows=Array.prototype.slice.call(document.querySelectorAll('#rank tbody tr.main'));
  function apply(){
    var t=q.value.toLowerCase().trim(), c=cat.value, shown=0;
    rows.forEach(function(r){
      var ok=(!c||r.getAttribute('data-cat')===c)&&(!t||r.getAttribute('data-text').indexOf(t)>-1);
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


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _band(score: float) -> tuple[str, str]:
    """Relative band within this dataset (not an absolute severity)."""
    if score >= 66.7:
        return "High", "high"
    if score >= 33.3:
        return "Medium", "med"
    return "Low", "low"


def _bar(pct: float, cls: str = "") -> str:
    pct = max(0.0, min(100.0, pct))
    return f'<div class="bar {cls}"><span style="width:{pct:.1f}%"></span></div>'


def _chips(fields: Any) -> str:
    return "".join(f'<span class="chip">{_e(f)}</span>' for f in sorted(fields, key=str.lower))


def _matrix_html(names: list[str], matrix: list[list[float]]) -> str:
    head = "".join(f"<th>{_e(n)}</th>" for n in names)
    body = ""
    for n, row in zip(names, matrix):
        body += f"<tr><th>{_e(n)}</th>" + "".join(f"<td>{v:.3f}</td>" for v in row) + "</tr>"
    return (f'<div class="scroll"><table class="matrix"><thead><tr><th></th>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table></div>")


def write_html_report(path: Path, args: argparse.Namespace, ranked: list[dict[str, Any]],
                      summary_rows: list[dict[str, Any]], access_rows: list[dict[str, Any]],
                      cat_weights: dict[str, float], crit_weights: list[float],
                      consistency: dict[str, Any]) -> None:
    hosts = {x["host"] for x in ranked}
    endpoints = {(x["host"], x["method"], x["endpoint"]) for x in ranked}
    replay_findings = sum(1 for x in ranked if x["replay_rows"])
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")

    out: list[str] = []
    out.append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
               "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
               "<title>WAScope Remediation Priority Report</title>"
               f"<style>{HTML_CSS}</style></head><body>")

    # ---- Header ----------------------------------------------------------
    out.append(
        '<header class="top"><div class="wrap">'
        "<h1>WAScope Remediation Priority Report</h1>"
        f'<div class="sub">AHP + TOPSIS &middot; generated {_e(generated)} &middot; '
        f"input: <code>{_e(args.input.name)}</code> &middot; host filter: "
        f"<code>{_e(args.host or 'all hosts')}</code></div>"
        '<nav class="toc"><a href="#summary">Summary</a><a href="#fix-order">Fix order</a>'
        '<a href="#endpoints">Endpoint findings</a><a href="#access">Access-control review</a>'
        '<a href="#method">Method &amp; weights</a><a href="#notes">Interpretation</a></nav>'
        "</div></header><main class=\"wrap\">"
    )

    # ---- Summary ---------------------------------------------------------
    out.append('<section id="summary"><h2>Summary</h2>')
    out.append('<div class="banner">Every item below is a <b>candidate indicator</b> based on field names, '
               "not a confirmed vulnerability. Verify each one against the real (redacted) response before "
               "reporting or fixing.</div><br>")
    if args.include_request_indicators:
        out.append('<div class="banner warn"><b>Request-side indicators are included</b> in this run '
                   "(review-only). Request parameters are not evidence that the API returned those values.</div><br>")
    stats = [
        (len(ranked), "Ranked findings"),
        (len(hosts), "Hosts"),
        (len(endpoints), "Unique endpoints"),
        (replay_findings, "Findings with replay evidence"),
        (len(access_rows), "Access-control groups"),
    ]
    out.append('<div class="cards">' + "".join(
        f'<div class="stat"><div class="n">{n}</div><div class="l">{_e(l)}</div></div>' for n, l in stats
    ) + "</div></section>")

    # ---- Fix order -------------------------------------------------------
    out.append('<section id="fix-order"><h2>Fix these categories in this order</h2>')
    for x in summary_rows:
        w = x["category_ahp_weight_percent"]
        eps = x["affected_endpoints"]
        out.append(
            '<div class="panel cat">'
            '<div class="cat-head">'
            f'<span class="badge-num">{x["fix_priority"]}</span>'
            f'<h3>{_e(x["remediation_group"])}</h3>'
            f'<span class="weight">AHP weight {w:.2f}%</span></div>'
            f"{_bar(w)}"
            '<dl class="kv">'
            f'<dt>Fields observed</dt><dd>{_chips(x["fields_found"]) or "&mdash;"}</dd>'
            f'<dt>Related names to inspect</dt><dd><span class="sub">{_e(x["common_fields_to_check"])}</span></dd>'
            f'<dt>Scope</dt><dd>{x["unique_endpoints"]} endpoint(s) across {x["unique_hosts"]} host(s); '
            f'{x["endpoint_findings"]} ranked finding(s)</dd>'
            f'<dt>Response evidence</dt><dd>captured rows: <b>{x["captured_response_evidence_rows"]}</b> &middot; '
            f'replay rows: <b>{x["replay_response_evidence_rows"]}</b></dd>'
            "</dl>"
            f'<div class="box"><b>Recommended remediation</b>{_e(x["recommended_fix"])}</div>'
            f'<div class="box"><b>How to verify</b>{_e(x["verification_steps"])}</div>'
            f"<details><summary>Affected endpoints ({len(eps)})</summary>"
            + "".join(f"<div><code>{_e(ep)}</code></div>" for ep in eps)
            + "</details></div>"
        )
    out.append("</section>")

    # ---- Endpoint ranking ------------------------------------------------
    present_cats = [c for c in CATEGORY_NAMES if any(x["category"] == c for x in ranked)]
    out.append('<section id="endpoints"><h2>Endpoint remediation ranking</h2>')
    out.append('<div class="panel">')
    out.append('<div class="controls">'
               '<input id="q" type="search" placeholder="Filter by host, endpoint, field...">'
               '<select id="cat"><option value="">All categories</option>'
               + "".join(f'<option value="{_e(c)}">{_e(c)}</option>' for c in present_cats)
               + '</select><button id="expand" type="button" style="padding:7px 12px">Expand all</button>'
               '<span class="count" id="cnt"></span></div>')
    out.append('<div class="sub" style="margin-bottom:8px">Click a row for the criterion scores, fix and verification steps. '
               "Priority bands (High / Medium / Low) are relative to the other findings in this dataset.</div>")
    out.append('<div class="scroll"><table id="rank"><thead><tr><th>#</th><th>TOPSIS</th><th>Category</th>'
               "<th>Host</th><th>Endpoint</th><th>Fields to review</th><th>Evidence</th></tr></thead><tbody>")
    for x in ranked:
        rem = REMEDIATION[x["category"]]
        label, cls = _band(x["topsis_score"])
        text = " ".join([x["host"], x["method"], x["endpoint"], x["category"], " ".join(x["fields"])]).lower()
        crit_html = "".join(
            f'<div>{_e(c)}: <b>{x["scores"][c]:.2f}</b> / 5{_bar(x["scores"][c] / 5 * 100)}</div>' for c in CRITERIA
        )
        out.append(
            f'<tr class="main" data-cat="{_e(x["category"])}" data-text="{_e(text)}">'
            f'<td>{x["priority_rank"]}</td>'
            f'<td class="score"><b>{x["topsis_score"]:.1f}</b> <span class="pill {cls}">{label}</span>'
            f'{_bar(x["topsis_score"], cls)}</td>'
            f'<td>{_e(x["category"])}</td><td>{_e(x["host"])}</td>'
            f'<td><span class="method">{_e(x["method"] or "?")}</span><code>{_e(x["endpoint"])}</code></td>'
            f'<td>{_chips(x["fields"])}</td>'
            f'<td>captured {x["captured_rows"]}<br>replay {x["replay_rows"]}</td></tr>'
            '<tr class="detail"><td colspan="7">'
            f'<h3>{_e(rem["issue"])}</h3>'
            f'<div class="crit">{crit_html}</div>'
            f'<div class="box"><b>Recommended fix</b>{_e(rem["action"])}</div>'
            f'<div class="box"><b>How to verify</b>{_e(rem["verification"])}</div>'
            f'<div class="sub">Evidence sources: {_e("; ".join(sorted(x["evidence_sources"], key=str.lower)) or "-")}'
            " &middot; Candidate indicator only; no confirmed unauthorized disclosure established by field names alone.</div>"
            "</td></tr>"
        )
    out.append("</tbody></table></div></div></section>")

    # ---- Access-control review ------------------------------------------
    out.append('<section id="access"><h2>Access-control review (identifiers)</h2><div class="panel">')
    out.append('<div class="sub" style="margin-bottom:10px">Identifier fields such as <code>user_id</code> or '
               "<code>account_id</code> are listed for manual object-level authorization testing. They are not "
               "ranked and are not proof of broken access control.</div>")
    if access_rows:
        out.append('<div class="scroll"><table><thead><tr><th>Host</th><th>Endpoint</th><th>Identifier fields</th>'
                   "<th>Evidence sources</th></tr></thead><tbody>")
        for x in access_rows:
            out.append(
                f'<tr><td>{_e(x["host"])}</td>'
                f'<td><span class="method">{_e(x["method"] or "?")}</span><code>{_e(x["endpoint"])}</code></td>'
                f'<td>{_chips(x["fields"])}</td>'
                f'<td>{_e("; ".join(sorted(x["evidence_sources"], key=str.lower)))}</td></tr>'
            )
        out.append("</tbody></table></div>")
        out.append('<div class="box"><b>Review action</b>Use two authorized test accounts. Verify whether changing the '
                   "object identifier returns another user's record; record only confirmed cross-account access.</div>")
    else:
        out.append("<p>No identifier indicators found in this dataset.</p>")
    out.append("</div></section>")

    # ---- Method ----------------------------------------------------------
    cat_c = consistency["category_level"]
    crit_c = consistency["ranking_criteria_level"]

    def cr_pill(c: dict[str, Any]) -> str:
        ok = c["CR_below_0_10"]
        return f'<span class="pill {"ok" if ok else "bad"}">CR {c["CR"]:.4f} {"&lt; 0.10 (consistent)" if ok else "&ge; 0.10 (review judgments)"}</span>'

    out.append('<section id="method"><h2>Method &amp; weights</h2><div class="panel">')
    out.append("<h3>Category weights (AHP level 1)</h3>")
    out.append('<table><thead><tr><th>Priority</th><th>Category</th><th>Weight</th><th></th></tr></thead><tbody>')
    for i, c in enumerate(CATEGORY_NAMES, 1):
        out.append(f"<tr><td>{i}</td><td>{_e(c)}</td><td>{cat_weights[c] * 100:.2f}%</td>"
                   f'<td style="width:35%">{_bar(cat_weights[c] * 100)}</td></tr>')
    out.append(f"</tbody></table><p>{cr_pill(cat_c)} &nbsp; &lambda;max = {cat_c['lambda_max']:.4f}, CI = {cat_c['CI']:.4f}</p>")
    out.append("<details><summary>Pairwise comparison matrix</summary>"
               + _matrix_html(CATEGORY_NAMES, CATEGORY_MATRIX) + "</details>")
    out.append("<h3 style=\"margin-top:22px\">Ranking criteria (AHP level 2)</h3>")
    out.append('<table><thead><tr><th>Criterion</th><th>Weight</th><th></th></tr></thead><tbody>')
    for c, w in zip(CRITERIA, crit_weights):
        out.append(f"<tr><td>{_e(c)}</td><td>{w * 100:.2f}%</td><td style=\"width:35%\">{_bar(w * 100)}</td></tr>")
    out.append(f"</tbody></table><p>{cr_pill(crit_c)} &nbsp; &lambda;max = {crit_c['lambda_max']:.4f}, CI = {crit_c['CI']:.4f}</p>")
    out.append("<details><summary>Pairwise comparison matrix</summary>"
               + _matrix_html(CRITERIA, CRITERIA_MATRIX) + "</details>")
    out.append('<p class="sub">TOPSIS normalises each criterion, applies the AHP weights, and scores each finding by its '
               "relative closeness to the best (ideal) and worst alternatives within this dataset.</p>")
    out.append("</div></section>")

    # ---- Interpretation --------------------------------------------------
    out.append('<section id="notes"><h2>Important interpretation</h2><div class="panel"><ul class="notes">'
               "<li>Do not rename <code>email</code>, <code>user</code> or <code>password</code> parameters as a security "
               "fix. Parameter names are not the root cause.</li>"
               "<li>First determine whether a field occurs in a request or a response. A request-only email/password "
               "parameter is expected in many login flows and is not evidence of leakage.</li>"
               "<li>Never return passwords, password hashes, reusable secrets or session tokens in API responses.</li>"
               "<li>Email is assigned to the login group only when its endpoint path indicates login/authentication; "
               "otherwise it is treated as PII.</li>"
               "<li>Account/resource identifiers are separated for manual object-level authorization testing.</li>"
               "<li>TOPSIS ranks candidate endpoint/category groups within this dataset. Scores are relative, not "
               "probabilities or CVSS values.</li>"
               "<li>AHP judgments and URL/host proxies are provisional. A low CR verifies arithmetic consistency, not "
               "empirical validity.</li>"
               "<li>Check target ownership and authorization before testing or making remediation claims.</li>"
               "</ul></div></section>")

    out.append(f"<footer>Generated by ahp_topsis_remediation_ranker.py on {_e(generated)}. "
               "No network access was used; values are derived from field names only.</footer>")
    out.append(f"</main><script>{HTML_JS}</script></body></html>")
    path.write_text("".join(out), encoding="utf-8")


def build_outputs(args: argparse.Namespace) -> tuple[int, int]:
    cat_w, cat_lam, cat_ci, cat_cr = ahp_weights(CATEGORY_MATRIX)
    cat_weights = dict(zip(CATEGORY_NAMES, cat_w))
    crit_w, crit_lam, crit_ci, crit_cr = ahp_weights(CRITERIA_MATRIX)
    findings, access_rows = load_findings(args.input, args.host, args.include_request_indicators)
    if not findings:
        raise ValueError("No response-side category indicators found. Check input/host filter; request indicators are excluded by default.")
    max_w = max(cat_weights.values())
    prepared = []
    for item in findings:
        item["scores"] = score_endpoint(item, cat_weights[item["category"]], max_w)
        prepared.append(item)
    ranked = topsis(prepared, crit_w)
    args.output.mkdir(parents=True, exist_ok=True)

    # Detailed ranked table: one row per endpoint + remediation issue.
    detail_rows = []
    detail_columns = [
        "priority_rank", "topsis_score_0_100", "remediation_group", "issue", "host", "method", "endpoint",
        "field_names_to_review", "evidence_sources", "captured_response_rows", "replay_response_rows",
        "category_ahp_weight", *CRITERIA, "recommended_fix", "verification_steps", "status_note",
    ]
    for x in ranked:
        rem = REMEDIATION[x["category"]]
        detail_rows.append({
            "priority_rank": x["priority_rank"], "topsis_score_0_100": x["topsis_score"],
            "remediation_group": x["category"], "issue": rem["issue"], "host": x["host"],
            "method": x["method"], "endpoint": x["endpoint"],
            "field_names_to_review": x["fields"], "evidence_sources": x["evidence_sources"],
            "captured_response_rows": x["captured_rows"], "replay_response_rows": x["replay_rows"],
            "category_ahp_weight": cat_weights[x["category"]], **x["scores"],
            "recommended_fix": rem["action"], "verification_steps": rem["verification"],
            "status_note": "Candidate indicator only; no confirmed unauthorized disclosure established by field names alone.",
        })
    csv_write(args.output / "endpoint_remediation_ranking.csv", detail_rows, detail_columns)

    # Remediation summary: one clean row per action group, in AHP category order.
    summary_rows = []
    for rank, category in enumerate(CATEGORY_NAMES, 1):
        category_items = [x for x in ranked if x["category"] == category]
        if not category_items:
            continue
        fields = set()
        endpoints = set()
        hosts = set()
        replay = captured = 0
        sources = set()
        for x in category_items:
            fields.update(x["fields"])
            endpoints.add(f"{x['method']} {x['endpoint']}")
            hosts.add(x["host"])
            replay += x["replay_rows"]
            captured += x["captured_rows"]
            sources.update(x["evidence_sources"])
        rem = REMEDIATION[category]
        summary_rows.append({
            "fix_priority": rank, "remediation_group": category,
            "category_ahp_weight_percent": cat_weights[category] * 100,
            "endpoint_findings": len(category_items), "unique_endpoints": len(endpoints),
            "unique_hosts": len(hosts), "captured_response_evidence_rows": captured,
            "replay_response_evidence_rows": replay,
            "fields_found": sorted(fields, key=str.lower),
            "common_fields_to_check": REMEDIATION[category]["field_examples"],
            "affected_endpoints": sorted(endpoints, key=str.lower),
            "evidence_sources": sorted(sources, key=str.lower),
            "recommended_fix": rem["action"], "verification_steps": rem["verification"],
            "status": "Review required; not a confirmed vulnerability",
        })
    csv_write(args.output / "remediation_priority_plan.csv", summary_rows, list(summary_rows[0].keys()))

    # Access-control indicators stay separate from the three leakage categories.
    access_rows.sort(key=lambda x: (x["host"], x["endpoint"], sorted(x["fields"], key=str.lower)[0] if x["fields"] else ""))
    access_csv = []
    for x in access_rows:
        access_csv.append({
            "host": x["host"], "method": x["method"], "endpoint": x["endpoint"],
            "identifier_field": x["fields"], "evidence_sources": x["evidence_sources"],
            "review_action": "Use two authorized test accounts. Verify whether changing the object identifier returns another user's record; record only confirmed cross-account access.",
            "status": "Identifier indicator only; access-control weakness not established.",
        })
    if access_csv:
        csv_write(args.output / "access_control_review.csv", access_csv, list(access_csv[0].keys()))
    else:
        csv_write(args.output / "access_control_review.csv", [], ["host", "method", "endpoint", "identifier_field", "evidence_sources", "review_action", "status"])

    csv_write(args.output / "ahp_category_weights.csv", [
        {"fix_priority": i + 1, "category": c, "ahp_weight": cat_weights[c], "weight_percent": cat_weights[c] * 100,
         "judgment": "Provisional; login/authentication first, financial second, PII third. Validate with expert assessment."}
        for i, c in enumerate(CATEGORY_NAMES)
    ], ["fix_priority", "category", "ahp_weight", "weight_percent", "judgment"])
    csv_write(args.output / "ahp_criterion_weights.csv", [
        {"criterion": c, "ahp_weight": w, "weight_percent": w * 100,
         "note": "Transparent heuristic. See README/report for limitations."}
        for c, w in zip(CRITERIA, crit_w)
    ], ["criterion", "ahp_weight", "weight_percent", "note"])

    consistency = {
        "category_level": {"lambda_max": cat_lam, "CI": cat_ci, "CR": cat_cr,
                           "CR_below_0_10": cat_cr < 0.10, "matrix_order": CATEGORY_NAMES,
                           "pairwise_matrix": CATEGORY_MATRIX, "weights": cat_weights},
        "ranking_criteria_level": {"lambda_max": crit_lam, "CI": crit_ci, "CR": crit_cr,
                                   "CR_below_0_10": crit_cr < 0.10, "matrix_order": CRITERIA,
                                   "pairwise_matrix": CRITERIA_MATRIX,
                                   "weights": dict(zip(CRITERIA, crit_w))},
    }
    (args.output / "ahp_consistency_and_matrices.json").write_text(json.dumps(consistency, indent=2), encoding="utf-8")

    # Text report in the requested remediation-first format.
    lines = [
        "WASCOPE REMEDIATION-FIRST PRIORITY REPORT (AHP + TOPSIS)",
        "=" * 78,
        f"Input CSV: {args.input}", f"Host filter: {args.host or 'ALL HOSTS'}",
        f"Endpoint/category findings ranked: {len(ranked)}",
        "Evidence basis: response-side field names only by default.",
        "",
        "FIX THESE CATEGORIES IN THIS ORDER",
        "-" * 78,
    ]
    for x in summary_rows:
        lines.extend([
            f"{x['fix_priority']}. {x['remediation_group']} (AHP weight: {x['category_ahp_weight_percent']:.2f}%)",
            f"   Fields observed in this dataset: {', '.join(x['fields_found']) or 'No field-name indicators found'}",
            f"   Other related field names to inspect: {x['common_fields_to_check']}",
            f"   Affected endpoints: {x['unique_endpoints']} across {x['unique_hosts']} host(s)",
            f"   Response evidence: captured={x['captured_response_evidence_rows']}, replay={x['replay_response_evidence_rows']}",
            f"   Recommended remediation: {x['recommended_fix']}",
            f"   Verification: {x['verification_steps']}",
            "",
        ])
    lines += ["TOP ENDPOINT REMEDIATION FINDINGS", "-" * 78]
    for x in ranked[:15]:
        lines.append(
            f"{x['priority_rank']}. [{x['category']}] {x['host']} | {x['method']} {x['endpoint']} | "
            f"Fields: {', '.join(sorted(x['fields'], key=str.lower))} | TOPSIS={x['topsis_score']:.2f}/100"
        )
    lines += [
        "", "IMPORTANT INTERPRETATION", "-" * 78,
        "Do not rename `email`, `user` or `password` parameters as a security fix. Parameter names are not the root cause.",
        "First determine whether the field occurs in a request or a response. A request-only email/password parameter is expected in many login flows and is not evidence of leakage.",
        "Never return passwords, password hashes, reusable secrets or session tokens in API responses.",
        "Email is assigned to the login group only when its endpoint path indicates login/authentication; otherwise it is treated as PII.",
        "Account/resource identifiers are separated for manual object-level authorization testing.",
        "TOPSIS ranks candidate endpoint/category groups within this dataset. Scores are relative, not probabilities or CVSS values.",
        "AHP judgements and URL/host proxies are provisional. A low CR verifies arithmetic consistency, not empirical validity.",
        "Check target ownership and authorization before testing or making remediation claims.",
    ]
    (args.output / "remediation_priority_report.txt").write_text("\n".join(lines), encoding="utf-8")

    html_path = None
    if not args.no_html:
        html_path = args.output / "remediation_priority_report.html"
        write_html_report(html_path, args, ranked, summary_rows, access_rows,
                          cat_weights, crit_w, consistency)

    print("Remediation-first AHP-TOPSIS analysis completed.")
    print(f"Ranked endpoint/category findings: {len(ranked)}")
    print(f"Access-control identifier groups for manual review: {len(access_rows)}")
    print(f"AHP category weights: Login={cat_weights[CATEGORY_NAMES[0]]*100:.2f}%, Financial={cat_weights[CATEGORY_NAMES[1]]*100:.2f}%, PII={cat_weights[CATEGORY_NAMES[2]]*100:.2f}%")
    print(f"AHP category CR={cat_cr:.5f}; ranking criteria CR={crit_cr:.5f}")
    print(f"Output folder: {args.output.resolve()}")
    if html_path:
        print(f"Main readable output: {html_path.name}  (open in a browser)")
        print("Plain-text version: remediation_priority_report.txt")
    else:
        print("Main readable output: remediation_priority_report.txt")
    return len(ranked), len(access_rows)


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    default_input = script_dir / "wascope_leak_classification.csv"
    if not default_input.is_file():
        default_input = script_dir / "wascope_classification_output" / "wascope_leak_classification.csv"
    parser = argparse.ArgumentParser(description="Generate remediation-first WAScope AHP-TOPSIS rankings.")
    parser.add_argument("--input", type=Path, default=default_input, help="Input from wascope_leak_classifier.py")
    parser.add_argument("--output", type=Path, default=script_dir / "ahp_topsis_remediation_results", help="Output folder")
    parser.add_argument("--host", default=None, help="Optional exact host filter")
    parser.add_argument("--include-request-indicators", action="store_true", help="Include request-only names for review; not treated as leakage proof")
    parser.add_argument("--no-html", action="store_true", help="Skip the HTML report (CSV/JSON/TXT outputs are still written)")
    args = parser.parse_args()
    args.input = args.input.expanduser().resolve()
    args.output = args.output.expanduser().resolve()
    if args.host:
        args.host = args.host.strip().lower()
    return args


if __name__ == "__main__":
    try:
        build_outputs(parse_args())
    except (OSError, ValueError, csv.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)