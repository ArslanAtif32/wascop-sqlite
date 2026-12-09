#!/usr/bin/env python3
"""Generate a host-specific WAScope HTML report from the SQLite database.

The report retains the original WAScope replay/source/sink view and adds
separate PII, login/authentication, and financial parameter findings.

Usage:
    python generate_host_report.py --host example.com
    python generate_host_report.py --host example.com --show-values
    python generate_host_report.py --host example.com --db data/wascope.sqlite3

By default, values are masked in the HTML report to avoid creating another
copy of captured personal data or credentials in clear text.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlparse


CATEGORIES = ("PII", "Login / Authentication", "Financial")

# The names are normalized before matching (camelCase -> snake_case;
# punctuation and whitespace -> underscores). Rules intentionally avoid very
# broad fragments such as just "id", which create many false positives.
LOGIN_TERMS = {
    "username", "user_name", "login", "login_id", "password", "passwd",
    "pwd", "passcode", "pin", "otp", "one_time_password", "verification_code",
    "auth", "authorization", "access_token", "refresh_token", "id_token",
    "token", "session", "session_id", "sessionid", "cookie", "credential",
    "credentials", "secret", "api_key", "apikey", "client_secret", "bearer",
    "csrf", "xsrf", "remember_me", "mfa", "totp", "security_code",
    "authenticated", "is_authenticated", "is_logged_in", "login_status", "auth_status",
    "current_user", "logged_in", "loggedin",
}

FINANCIAL_TERMS = {
    "bank", "bank_name", "bank_account", "bank_account_number", "account_number",
    "account_no", "iban", "swift", "routing_number", "sort_code", "card",
    "card_number", "credit_card", "debit_card", "cvv", "cvc", "expiry",
    "expiration", "payment", "payment_method", "transaction", "transaction_id",
    "invoice", "wallet", "balance", "amount", "salary", "income", "tax",
    "billing", "price", "fund", "financial", "alipay", "wechat_pay",
}

PII_TERMS = {
    "name", "first_name", "firstname", "last_name", "lastname", "full_name",
    "display_name", "email", "email_address", "phone", "phone_number", "mobile",
    "mobile_number", "telephone", "tel", "date_of_birth", "birth_date", "birthdate",
    "dob", "birthday", "age", "gender", "sex", "address", "street", "city",
    "postal_code", "postcode", "zip", "zip_code", "country", "nationality",
    "national_id", "nationalid", "cnic", "ssn", "social_security", "passport",
    "passport_number", "driver_license", "license_number", "ip_address", "mac_address",
    "gps", "latitude", "longitude", "location", "user_id", "customer_id",
    "student_id", "employee_id", "avatar", "photo", "profile_image",
}


def normalize_host(value: str) -> str:
    """Accept either a hostname or URL and return a normalized hostname."""
    value = (value or "").strip()
    if not value:
        return ""
    parsed = urlparse(value if "://" in value else "//" + value)
    host = parsed.hostname or value.split("/", 1)[0].split(":", 1)[0]
    return host.lower().rstrip(".")


def normalize_key(value: Any) -> str:
    text = str(value)
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    text = re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").lower()
    return text


def classify_parameter(key: str) -> str | None:
    """Classify a parameter by name. Authentication and payment terms win ties."""
    normalized = normalize_key(key)
    if not normalized:
        return None
    tokens = set(normalized.split("_"))
    compact = normalized.replace("_", "")

    def matches(terms: set[str]) -> bool:
        for term in terms:
            if "_" in term:
                if term in normalized or term.replace("_", "") in compact:
                    return True
            elif term in tokens or (len(term) >= 5 and term in compact):
                return True
        return False

    if matches(LOGIN_TERMS):
        return "Login / Authentication"
    if matches(FINANCIAL_TERMS):
        return "Financial"
    if matches(PII_TERMS):
        return "PII"
    return None


def flatten_json(value: Any, prefix: str = "") -> Iterable[tuple[str, Any]]:
    """Yield (leaf-key-path, value) pairs from nested JSON-compatible data."""
    if isinstance(value, dict):
        for key, child in value.items():
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            yield from flatten_json(child, child_prefix)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_prefix = f"{prefix}[{index}]" if prefix else str(index)
            yield from flatten_json(child, child_prefix)
    else:
        yield prefix or "value", value


def parse_json(value: Any) -> Any | None:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None


def parse_parameter_blob(value: Any) -> Any | None:
    """Parse JSON parameters first, then URL-encoded query/form parameters."""
    parsed = parse_json(value)
    if parsed is not None:
        return parsed
    if value is None:
        return None
    text = str(value).strip().lstrip("?")
    if not text or "=" not in text:
        return None
    pairs = parse_qsl(text, keep_blank_values=True)
    return dict(pairs) if pairs else None


def safe_value(value: Any, show_values: bool) -> str:
    if show_values:
        if isinstance(value, (dict, list)):
            return json.dumps(value, ensure_ascii=False, default=str)
        return str(value)
    if value is None:
        return "(null)"
    text = str(value)
    if not text:
        return "(empty)"
    # Keep only a small suffix, useful for distinguishing test values without
    # exposing full passwords, tokens, personal information, or account data.
    if len(text) <= 4:
        return "[REDACTED]"
    suffix = re.sub(r"\s+", "", text)[-4:]
    return f"[REDACTED] …{suffix}"


def table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def get_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')}


def fetch_host_rows(
    conn: sqlite3.Connection,
    table: str,
    host: str,
    include_subdomains: bool,
) -> list[dict[str, Any]]:
    if not table_exists(conn, table):
        return []
    cols = get_columns(conn, table)
    if "host" not in cols:
        return []
    if include_subdomains:
        rows = conn.execute(
            f'SELECT * FROM "{table}" WHERE host = ? COLLATE NOCASE OR host LIKE ? COLLATE NOCASE',
            (host, "%" + "." + host),
        ).fetchall()
    else:
        rows = conn.execute(
            f'SELECT * FROM "{table}" WHERE host = ? COLLATE NOCASE', (host,)
        ).fetchall()
    # Normalize and verify after the SQL filter as a defensive check. The DB
    # stores request_data.host (a hostname), not the full request URL.
    result: list[dict[str, Any]] = []
    for row in rows:
        record = dict(row)
        row_host = normalize_host(str(record.get("host") or ""))
        matches = row_host == host or (include_subdomains and row_host.endswith("." + host))
        if matches:
            result.append(record)
    return result


def add_record_findings(
    findings: list[dict[str, Any]],
    *,
    record: dict[str, Any],
    table: str,
    host: str,
    show_values: bool,
    include_response: bool = True,
) -> None:
    """Extract category matches from the parameter and response columns."""
    method = str(record.get("method") or "").upper()
    endpoint = str(record.get("url") or "")
    referer = str(record.get("referer") or "")
    row_id = record.get("id", "")

    sources: list[tuple[str, Any]] = []
    if table == "request_record":
        for col, label in (
            ("get_params", "GET parameters"),
            ("post_params", "POST parameters"),
            ("get_sensitive", "GET sensitive parameters"),
            ("post_sensitive", "POST sensitive parameters"),
            ("path_sensitive", "URL path parameters"),
        ):
            if record.get(col):
                sources.append((label, parse_parameter_blob(record.get(col))))
        if include_response:
            sources.extend([
                ("Response body", parse_json(record.get("response"))),
                ("Detected response fields", parse_json(record.get("response_sensitive"))),
            ])
    else:
        sources.extend([
            ("Replay generated parameters", parse_parameter_blob(record.get("gen_params"))),
            ("Replay response body", parse_json(record.get("response"))),
            ("Detected replay response fields", parse_json(record.get("response_sensitive"))),
        ])

    seen: set[tuple[str, str, str]] = set()
    for source_label, parsed in sources:
        if parsed is None:
            continue
        # Path-sensitive data can be a plain list of parameter-like path terms.
        for field_name, field_value in flatten_json(parsed):
            category = classify_parameter(field_name)
            if category is None and source_label == "URL path parameters":
                category = classify_parameter(str(field_value))
                if category:
                    field_name = str(field_value)
            if category is None:
                continue
            value_text = safe_value(field_value, show_values)
            unique_key = (source_label, normalize_key(field_name), value_text)
            if unique_key in seen:
                continue
            seen.add(unique_key)
            findings.append({
                "category": category,
                "host": host,
                "method": method,
                "endpoint": endpoint,
                "referer": referer,
                "source": source_label,
                "field": field_name,
                "value": value_text,
                "table": table,
                "row_id": row_id,
                "gen_params": str(record.get("gen_params") or ""),
                "origin_url": str(record.get("origin_url") or ""),
                "source_count": record.get("response_exists_sensitive", ""),
            })


def html_escape(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def render_table(rows: list[dict[str, Any]], headers: list[tuple[str, str]]) -> str:
    if not rows:
        return '<p class="empty">No matching parameters were found in this category for the selected host.</p>'
    head = "".join(f"<th>{html_escape(label)}</th>" for _, label in headers)
    body_parts: list[str] = []
    for row in rows:
        cells = "".join(f"<td>{html_escape(row.get(key, ''))}</td>" for key, _ in headers)
        body_parts.append(f"<tr>{cells}</tr>")
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{"".join(body_parts)}</tbody></table></div>'


def build_html(host: str, request_rows: list[dict[str, Any]], replay_rows: list[dict[str, Any]], findings: list[dict[str, Any]], show_values: bool) -> str:
    counts = Counter(item["category"] for item in findings)
    total = len(findings)
    cards = "".join(
        f'<div class="metric"><span>{html_escape(category)}</span><strong>{counts.get(category, 0)}</strong></div>'
        for category in CATEGORIES
    )

    category_sections: list[str] = []
    columns = [
        ("method", "Method"), ("endpoint", "Endpoint"), ("source", "Source"),
        ("field", "Parameter / JSON field"), ("value", "Value"),
        ("referer", "Referer"), ("table", "DB table"), ("row_id", "Row ID"),
    ]
    for category in CATEGORIES:
        category_rows = [item for item in findings if item["category"] == category]
        category_sections.append(
            f'<section id="{html_escape(category.lower().replace(" / ", "-").replace(" ", "-"))}">'
            f'<h2>{html_escape(category)} <span class="count">{len(category_rows)}</span></h2>'
            f'{render_table(category_rows, columns)}</section>'
        )

    # Re-create the original ReportGenerator view for every replay row WAScope
    # flagged, not only rows matched by the new category rules. This preserves
    # the old report's broader "sensitive response" evidence as well.
    replay_view = []
    for row in replay_rows:
        matched = [f for f in findings if f["table"] == "request_record_second" and f["row_id"] == row.get("id")]
        sensitive_source = parse_json(row.get("response_sensitive"))
        source_parts = []
        if sensitive_source is not None:
            for field_name, field_value in flatten_json(sensitive_source):
                source_parts.append(f'{field_name}={safe_value(field_value, show_values)}')
        elif row.get("response_sensitive"):
            source_parts.append(safe_value(row.get("response_sensitive"), show_values))
        if not source_parts and not matched and not row.get("response_exists_sensitive"):
            continue
        categories = sorted({f["category"] for f in matched})
        replay_view.append({
            "gen_params": row.get("gen_params", ""),
            "path": row.get("referer", ""),
            "api": row.get("origin_url", ""),
            "sink": row.get("url", ""),
            "categories": ", ".join(categories) if categories else "Other / WAScope flagged",
            "source": "; ".join(source_parts) if source_parts else "; ".join(f'{f["field"]}={f["value"]}' for f in matched),
            "source_count": row.get("response_exists_sensitive", ""),
        })
    replay_columns = [
        ("gen_params", "Generate params"), ("path", "Path / Referer"),
        ("api", "Original API"), ("sink", "Replayed API (Sink)"),
        ("categories", "Category"), ("source", "Source fields and values"),
        ("source_count", "Sensitive field count"),
    ]

    disclaimer = (
        "Values are masked in this report." if not show_values else
        "Raw values were explicitly enabled. Protect this report as sensitive data."
    )
    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>WAScope Host Report: {html_escape(host)}</title>
<style>
:root{{--ink:#172033;--muted:#667085;--line:#d9dee8;--paper:#f6f8fb;--head:#eaf0f8;--blue:#244b78;}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--paper);color:var(--ink);font:14px/1.5 Arial,Helvetica,sans-serif}}
header{{background:#fff;border-bottom:1px solid var(--line);padding:28px max(22px,calc((100vw - 1280px)/2)) 22px}}
h1{{font-size:26px;margin:0 0 5px}} .subtitle{{color:var(--muted)}} main{{max-width:1280px;margin:24px auto;padding:0 20px}}
.metrics{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:18px 0 28px}}
.metric{{background:#fff;border:1px solid var(--line);border-radius:9px;padding:15px 17px}}
.metric span{{display:block;color:var(--muted);font-size:12px}} .metric strong{{display:block;font-size:26px;margin-top:3px}}
section{{background:#fff;border:1px solid var(--line);border-radius:9px;padding:18px;margin:18px 0 22px}}
h2{{font-size:19px;margin:0 0 14px;color:var(--blue)}} h3{{font-size:16px;margin:18px 0 10px}}
.count{{font-size:12px;color:var(--muted);font-weight:normal;margin-left:6px}}
.table-wrap{{width:100%;overflow-x:auto}} table{{border-collapse:collapse;width:100%;min-width:820px}}
th{{background:var(--head);font-weight:700;text-align:left}} th,td{{border:1px solid var(--line);padding:8px 9px;vertical-align:top;overflow-wrap:anywhere}}
td{{white-space:pre-wrap}} tr:nth-child(even) td{{background:#fbfcfe}} .empty{{color:var(--muted);margin:6px 0}}
.notice{{background:#fff7e6;border:1px solid #f0d9a6;border-radius:7px;padding:11px 13px;color:#654b16}}
footer{{color:var(--muted);font-size:12px;padding:12px 2px 30px}}
@media(max-width:760px){{.metrics{{grid-template-columns:repeat(2,minmax(0,1fr))}}h1{{font-size:21px}}}}
</style>
</head><body>
<header><h1>Host: {html_escape(host)} - WAScope Analysis Report</h1>
<div class="subtitle">Host-specific findings from the SQLite database</div></header>
<main>
<div class="notice"><strong>Detection note:</strong> categories are assigned from parameter / JSON field names using keyword patterns. A match is an indicator for manual verification, not proof that the value is valid, exploitable, or exposed to an unauthorized user. {html_escape(disclaimer)}</div>
<div class="metrics">
<div class="metric"><span>Total categorized findings</span><strong>{total}</strong></div>
{cards}
</div>
<section><h2>Original WAScope replay / source-sink view</h2>
<p class="subtitle">This follows the original report structure: generated parameters, referer/path, original API, replayed API (sink), response source fields, and sensitive-field count.</p>
{render_table(replay_view, replay_columns)}</section>
{''.join(category_sections)}
<section><h2>Database coverage</h2>
<p>Host-matched rows read from <code>request_record</code>: <strong>{len(request_rows)}</strong></p>
<p>Host-matched rows read from <code>request_record_second</code>: <strong>{len(replay_rows)}</strong></p>
<p class="subtitle">The report scans GET and POST parameters, URL path indicators, JSON responses, replay-generated parameters, and replay response fields when those columns are present.</p>
</section>
<footer>Generated by generate_host_report.py. Host matching is exact by default. Source values are masked unless --show-values is supplied.</footer>
</main></body></html>'''


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a host-specific WAScope PII/login/financial HTML report.")
    parser.add_argument("--host", required=True, help="Hostname to report on, e.g. www.example.com")
    parser.add_argument("--db", default=None, help="SQLite database path (default: ./data/wascope.sqlite3 relative to this script)")
    parser.add_argument("--output", default=None, help="Output directory (default: ./report_output relative to this script)")
    parser.add_argument("--include-subdomains", action="store_true", help="Also include subdomains of --host")
    parser.add_argument("--show-values", action="store_true", help="Show raw values. Use only with authorized test data and protect the HTML report.")
    args = parser.parse_args()

    host = normalize_host(args.host)
    if not host:
        parser.error("--host must contain a valid hostname")

    project_dir = Path(__file__).resolve().parent
    db_path = Path(args.db).expanduser() if args.db else project_dir / "data" / "wascope.sqlite3"
    if not db_path.is_absolute():
        db_path = (Path.cwd() / db_path).resolve() if args.db else db_path.resolve()
    if not db_path.exists():
        print(f"ERROR: SQLite database was not found: {db_path}", file=sys.stderr)
        return 2

    output_dir = Path(args.output).expanduser() if args.output else project_dir / "report_output"
    if not output_dir.is_absolute():
        output_dir = (Path.cwd() / output_dir).resolve() if args.output else output_dir.resolve()

    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        request_rows = fetch_host_rows(conn, "request_record", host, args.include_subdomains)
        replay_rows = fetch_host_rows(conn, "request_record_second", host, args.include_subdomains)
        conn.close()
    except sqlite3.Error as exc:
        print(f"ERROR: Could not read SQLite database: {exc}", file=sys.stderr)
        return 3

    findings: list[dict[str, Any]] = []
    for record in request_rows:
        add_record_findings(findings, record=record, table="request_record", host=host, show_values=args.show_values)
    for record in replay_rows:
        add_record_findings(findings, record=record, table="request_record_second", host=host, show_values=args.show_values)

    output_dir.mkdir(parents=True, exist_ok=True)
    safe_host = re.sub(r"[^A-Za-z0-9._-]+", "_", host)
    output_file = output_dir / f"{safe_host}__report.html"
    report = build_html(host, request_rows, replay_rows, findings, args.show_values)
    output_file.write_text(report, encoding="utf-8")

    counts = Counter(item["category"] for item in findings)
    print(f"Report generated: {output_file}")
    print(f"Host: {host}")
    print(f"Rows: request_record={len(request_rows)}, request_record_second={len(replay_rows)}")
    print(f"Findings: total={len(findings)}, PII={counts.get('PII', 0)}, login={counts.get('Login / Authentication', 0)}, financial={counts.get('Financial', 0)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
