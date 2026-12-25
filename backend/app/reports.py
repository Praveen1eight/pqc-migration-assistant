"""
Deterministic scan report generation (JSON, CSV, and printable HTML).

All scanned content rendered in HTML is escaped via html.escape(..., quote=True).
All CSV cells are guarded against spreadsheet formula injection.
Code findings and dependency findings are separated in summaries and HTML sections.
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import html
import io
from typing import Any, Final

from app.models.finding import Operation, RiskClass
from app.recommend import generate_recommendations

REPORT_SCHEMA_VERSION: Final[str] = "1.0"

KNOWN_LIMITATIONS: Final[tuple[str, ...]] = (
    "Static analysis only (Python AST and manifest parsing); scanned code is never executed, "
    "and runtime dynamic selection, reflection, or cross-module call graphs are not resolved.",
    "Language scope is currently Python source files and recognized dependency manifests; "
    "pure-Python primitive implementations (e.g., python-rsa, python-ecdsa) or C-extensions "
    "(ctypes/cffi) are not detected at the arithmetic primitive level.",
    "Key and certificate load operations (operation=key-load) cannot determine the underlying "
    "algorithm statically and require manual inspection of the key or certificate artifact.",
    "PQC candidate libraries are unverified for compatibility, maturity, and licensing "
    "(library_verified=false); NIST FIPS 203/204/205 section references in the knowledge base "
    "remain unverified against the published PDFs.",
    "Risk classification is context-blind for certain constructions (such as SHA-1 inside HMAC) "
    "and cannot determine data confidentiality lifetimes or runtime TLS negotiation.",
    "No claim of being invulnerable is made; no_known_quantum_risk means no known quantum break "
    "beyond Grover margin reductions, not immunity from implementation or protocol flaws.",
)

_RISK_CLASS_LABELS: Final[dict[str, str]] = {
    RiskClass.QUANTUM_VULNERABLE.value: "Quantum vulnerable",
    RiskClass.CLASSICAL_WEAK.value: "Classical weak",
    RiskClass.QUANTUM_REDUCED_MARGIN.value: "Quantum reduced margin",
    RiskClass.NO_KNOWN_QUANTUM_RISK.value: "No known quantum risk",
    RiskClass.UNKNOWN.value: "Unknown",
}

_CSV_FORMULA_PREFIXES: Final[tuple[str, ...]] = ("=", "+", "-", "@", "\t", "\r")

_CSV_COLUMNS: Final[tuple[str, ...]] = (
    "scan_id",
    "project_name",
    "scanner_version",
    "finding_category",
    "finding_id",
    "file_path",
    "line_number",
    "language",
    "path_kind",
    "algorithm",
    "api_or_library",
    "operation",
    "risk_class",
    "confidence",
    "priority",
    "pqc_algorithm",
    "fips_standard",
    "conservative_algorithm",
    "conservative_fips",
    "classical_replacement",
    "hybrid",
    "hybrid_reason",
    "candidate_libraries",
    "library_verified",
    "evidence",
    "explanation",
    "remediation",
    "rationale",
    "known_limitations",
)


def sanitize_csv_cell(value: Any) -> str:
    """
    Neutralize spreadsheet formula injection by prefixing risky leading characters
    (=, +, -, @, tab, CR, or leading whitespace followed by =, +, -, @) with a single quote.
    """
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    stripped = text.lstrip()
    if text.startswith(_CSV_FORMULA_PREFIXES) or (
        stripped and stripped[0] in ("=", "+", "-", "@")
    ):
        return f"'{text}"
    return text


def _iso_or_none(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.isoformat()


def _esc(value: Any) -> str:
    """Escape any value for HTML text or attribute interpolation."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _format_risk_label(risk_class: str) -> str:
    return _RISK_CLASS_LABELS.get(risk_class, risk_class)


def _serialize_finding(finding: Any, rec: Any) -> dict[str, Any]:
    return {
        "id": str(finding.id),
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "language": finding.language,
        "algorithm": finding.algorithm,
        "api_or_library": finding.api_or_library,
        "operation": finding.operation,
        "risk_class": finding.risk_class,
        "confidence": finding.confidence,
        "path_kind": rec.path_kind,
        "priority": rec.priority.value if hasattr(rec.priority, "value") else str(rec.priority),
        "explanation": finding.explanation,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "parameters": finding.parameters or {},
    }


def _serialize_recommendation(finding: Any, rec: Any, category: str) -> dict[str, Any]:
    return {
        "finding_id": str(rec.finding_id),
        "finding_category": category,
        "finding_file_path": finding.file_path,
        "finding_line_number": finding.line_number,
        "finding_algorithm": finding.algorithm,
        "finding_operation": finding.operation,
        "finding_risk_class": finding.risk_class,
        "pqc_algorithm": rec.pqc_algorithm,
        "fips_standard": (
            rec.fips_standard.value if hasattr(rec.fips_standard, "value") else rec.fips_standard
        ),
        "conservative_algorithm": rec.conservative_algorithm,
        "conservative_fips": (
            rec.conservative_fips.value
            if hasattr(rec.conservative_fips, "value")
            else rec.conservative_fips
        ),
        "classical_replacement": rec.classical_replacement,
        "priority": rec.priority.value if hasattr(rec.priority, "value") else str(rec.priority),
        "priority_reason": rec.priority_reason,
        "path_kind": rec.path_kind,
        "rationale": rec.rationale,
        "hybrid": rec.hybrid,
        "hybrid_reason": rec.hybrid_reason,
        "candidate_libraries": list(rec.candidate_libraries),
        "candidate_libraries_notice": rec.candidate_libraries_notice,
        "library_verified": rec.library_verified,
    }


def build_scan_report(scan: Any, default_scanner_version: str) -> dict[str, Any]:
    """
    Build a deterministic structured report dictionary for a scan,
    separating code findings from dependency findings in both summary counts and lists.
    """
    findings = list(getattr(scan, "findings", []) or [])
    recommendations = generate_recommendations(findings)

    by_risk_class: dict[str, int] = {rc.value: 0 for rc in RiskClass}
    by_priority: dict[str, int] = {"high": 0, "medium": 0, "low": 0, "review": 0}
    by_path_kind: dict[str, int] = {"production": 0, "test": 0, "example": 0, "vendored": 0}
    dep_by_risk_class: dict[str, int] = {rc.value: 0 for rc in RiskClass}
    hybrid_required = 0

    code_findings: list[dict[str, Any]] = []
    dependency_findings: list[dict[str, Any]] = []
    serialized_recs: list[dict[str, Any]] = []

    for finding, rec in zip(findings, recommendations):
        is_dep = str(finding.operation).strip().lower() == Operation.DEPENDENCY.value
        category = "dependency" if is_dep else "code"
        item = _serialize_finding(finding, rec)
        serialized_recs.append(_serialize_recommendation(finding, rec, category))

        if is_dep:
            dependency_findings.append(item)
            dep_risk = str(finding.risk_class).strip().lower()
            dep_by_risk_class[dep_risk] = dep_by_risk_class.get(dep_risk, 0) + 1
        else:
            code_findings.append(item)
            risk_key = str(finding.risk_class).strip().lower()
            by_risk_class[risk_key] = by_risk_class.get(risk_key, 0) + 1

            prio_key = item["priority"].lower()
            by_priority[prio_key] = by_priority.get(prio_key, 0) + 1

            pk_key = str(rec.path_kind).lower()
            by_path_kind[pk_key] = by_path_kind.get(pk_key, 0) + 1

            if rec.hybrid:
                hybrid_required += 1

    project = getattr(scan, "project", None)
    project_name = project.name if project else "unknown-project"
    project_desc = project.description if project else ""

    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project": {
            "id": str(scan.project_id),
            "name": project_name,
            "description": project_desc,
        },
        "scan": {
            "id": str(scan.id),
            "status": str(scan.status),
            "source_path": scan.source_path,
            "scanner_version": scan.scanner_version or default_scanner_version,
            "languages": list(scan.languages or []),
            "warnings": list(scan.warnings or []),
            "started_at": _iso_or_none(scan.started_at),
            "completed_at": _iso_or_none(scan.completed_at),
            "created_at": _iso_or_none(scan.created_at),
        },
        "summary": {
            "total_findings": len(findings),
            "code_findings_count": len(code_findings),
            "dependency_findings_count": len(dependency_findings),
            "by_risk_class": by_risk_class,
            "by_priority": by_priority,
            "by_path_kind": by_path_kind,
            "hybrid_required": hybrid_required,
            "dependency_by_risk_class": dep_by_risk_class,
        },
        "code_findings": code_findings,
        "dependency_findings": dependency_findings,
        "recommendations": serialized_recs,
        "known_limitations": list(KNOWN_LIMITATIONS),
    }


def render_report_csv(report: dict[str, Any]) -> str:
    """
    Render the scan report as CSV with formula-injection protection on every string cell.
    """
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)

    scan = report["scan"]
    project = report["project"]
    limitations_joined = " | ".join(report["known_limitations"])
    rec_by_finding = {r["finding_id"]: r for r in report["recommendations"]}

    combined = [
        ("code", f) for f in report["code_findings"]
    ] + [
        ("dependency", f) for f in report["dependency_findings"]
    ]

    for category, finding in combined:
        rec = rec_by_finding.get(finding["id"], {})
        candidate_libs = "; ".join(rec.get("candidate_libraries", []))
        row = [
            sanitize_csv_cell(scan["id"]),
            sanitize_csv_cell(project["name"]),
            sanitize_csv_cell(scan["scanner_version"]),
            sanitize_csv_cell(category),
            sanitize_csv_cell(finding["id"]),
            sanitize_csv_cell(finding["file_path"]),
            finding["line_number"],
            sanitize_csv_cell(finding["language"]),
            sanitize_csv_cell(finding["path_kind"]),
            sanitize_csv_cell(finding["algorithm"]),
            sanitize_csv_cell(finding["api_or_library"]),
            sanitize_csv_cell(finding["operation"]),
            sanitize_csv_cell(finding["risk_class"]),
            sanitize_csv_cell(finding["confidence"]),
            sanitize_csv_cell(finding["priority"]),
            sanitize_csv_cell(rec.get("pqc_algorithm")),
            sanitize_csv_cell(rec.get("fips_standard")),
            sanitize_csv_cell(rec.get("conservative_algorithm")),
            sanitize_csv_cell(rec.get("conservative_fips")),
            sanitize_csv_cell(rec.get("classical_replacement")),
            str(bool(rec.get("hybrid", False))).lower(),
            sanitize_csv_cell(rec.get("hybrid_reason")),
            sanitize_csv_cell(candidate_libs),
            str(bool(rec.get("library_verified", False))).lower(),
            sanitize_csv_cell(finding["evidence"]),
            sanitize_csv_cell(finding["explanation"]),
            sanitize_csv_cell(finding["remediation"]),
            sanitize_csv_cell(rec.get("rationale")),
            sanitize_csv_cell(limitations_joined),
        ]
        writer.writerow(row)

    return output.getvalue()


def _render_findings_table_html(
    findings: list[dict[str, Any]],
    *,
    empty_message: str,
) -> str:
    if not findings:
        return f'<p class="empty-note">{_esc(empty_message)}</p>'

    rows_html: list[str] = []
    for f in findings:
        risk_val = str(f["risk_class"])
        rows_html.append(
            "<tr>"
            f'<td><code>{_esc(f["file_path"])}:{_esc(f["line_number"])}</code>'
            f'<div class="meta">{_esc(f["path_kind"])} · {_esc(f["language"])}</div></td>'
            f'<td><strong>{_esc(f["algorithm"])}</strong>'
            f'<div class="meta">{_esc(f["api_or_library"])}</div></td>'
            f'<td>{_esc(f["operation"])}</td>'
            f'<td><span class="badge risk-{_esc(risk_val)}">{_esc(_format_risk_label(risk_val))}</span></td>'
            f'<td>{_esc(f["confidence"])}</td>'
            f'<td><pre class="evidence">{_esc(f["evidence"])}</pre>'
            f'<div class="meta">{_esc(f["explanation"])}</div></td>'
            "</tr>"
        )

    return (
        "<table>"
        "<thead><tr>"
        "<th>Location</th><th>Algorithm / API</th><th>Operation</th>"
        "<th>Risk Class</th><th>Confidence</th><th>Evidence &amp; Explanation</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table>"
    )


def _render_recommendations_html(recommendations: list[dict[str, Any]]) -> str:
    if not recommendations:
        return '<p class="empty-note">No recommendations generated because no findings were recorded.</p>'

    rows_html: list[str] = []
    for rec in recommendations:
        if rec.get("pqc_algorithm"):
            target = rec["pqc_algorithm"]
            if rec.get("fips_standard"):
                target = f"{target} ({rec['fips_standard']})"
            if rec.get("conservative_algorithm"):
                cons = rec["conservative_algorithm"]
                if rec.get("conservative_fips"):
                    cons = f"{cons} ({rec['conservative_fips']})"
                target = f"{target} | Conservative: {cons}"
        elif rec.get("classical_replacement"):
            target = f"Classical replacement: {rec['classical_replacement']}"
        else:
            target = "Determine key type or purpose first"

        hybrid_note = (
            f"Yes — {rec['hybrid_reason']}" if rec.get("hybrid") and rec.get("hybrid_reason")
            else ("Yes" if rec.get("hybrid") else "No")
        )
        libs = ", ".join(rec.get("candidate_libraries") or []) or "None listed"
        libs_status = "unverified" if not rec.get("library_verified") else "verified"

        rows_html.append(
            "<tr>"
            f'<td><code>{_esc(rec["finding_file_path"])}:{_esc(rec["finding_line_number"])}</code>'
            f'<div class="meta">{_esc(rec["finding_category"])} · {_esc(rec["finding_algorithm"])} ({_esc(rec["finding_operation"])})</div></td>'
            f'<td><span class="badge">{_esc(rec["priority"])}</span>'
            f'<div class="meta">{_esc(rec["priority_reason"])}</div></td>'
            f'<td><strong>{_esc(target)}</strong>'
            f'<div class="meta">Hybrid: {_esc(hybrid_note)}</div></td>'
            f'<td>{_esc(libs)} <span class="meta">({_esc(libs_status)})</span>'
            f'<div class="meta">{_esc(rec.get("candidate_libraries_notice"))}</div></td>'
            f'<td>{_esc(rec["rationale"])}</td>'
            "</tr>"
        )

    return (
        "<table>"
        "<thead><tr>"
        "<th>Finding</th><th>Priority</th><th>Recommended Target</th>"
        "<th>Candidate Libraries</th><th>Rationale</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table>"
    )


def render_report_html(report: dict[str, Any]) -> str:
    """
    Render a standalone printable HTML report (browser print-to-PDF compatible)
    with escaped scanned content and separate code, dependency, recommendation,
    and limitations sections.
    """
    project = report["project"]
    scan = report["scan"]
    summary = report["summary"]
    by_risk = summary["by_risk_class"]

    languages_str = ", ".join(scan["languages"]) if scan["languages"] else "None detected"
    warnings_items = "".join(f"<li>{_esc(w)}</li>" for w in scan["warnings"])
    warnings_block = (
        f'<section class="card"><h2>Scan Warnings</h2><ul>{warnings_items}</ul></section>'
        if warnings_items
        else ""
    )

    limitations_items = "".join(f"<li>{_esc(item)}</li>" for item in report["known_limitations"])

    code_table = _render_findings_table_html(
        report["code_findings"],
        empty_message="No code findings detected in this scan.",
    )
    dep_table = _render_findings_table_html(
        report["dependency_findings"],
        empty_message="No dependency findings detected in this scan.",
    )
    recs_table = _render_recommendations_html(report["recommendations"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PQC Scan Report - {_esc(project["name"])}</title>
  <style>
    :root {{
      color-scheme: light;
      --bg: #ffffff;
      --surface: #f8fafc;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0f766e;
      --vuln: #b91c1c;
      --weak: #b45309;
      --margin: #0369a1;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 24px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      line-height: 1.5;
      color: var(--text);
      background: var(--bg);
    }}
    .container {{ max-width: 1120px; margin: 0 auto; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      border-bottom: 2px solid var(--text);
      padding-bottom: 14px;
      margin-bottom: 20px;
    }}
    h1 {{ margin: 0 0 4px 0; font-size: 22px; }}
    h2 {{ margin: 0 0 10px 0; font-size: 16px; color: var(--text); }}
    .subtitle {{ color: var(--muted); font-size: 12px; }}
    .print-btn {{
      padding: 8px 14px;
      font-size: 12px;
      font-weight: 600;
      color: #ffffff;
      background: var(--accent);
      border: none;
      border-radius: 6px;
      cursor: pointer;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 10px;
      margin-bottom: 18px;
    }}
    .stat-box {{
      border: 1px solid var(--border);
      background: var(--surface);
      border-radius: 6px;
      padding: 10px 12px;
    }}
    .stat-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; }}
    .stat-value {{ font-size: 15px; font-weight: 600; margin-top: 2px; word-break: break-word; }}
    .card {{
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 18px;
      background: #ffffff;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
      margin-top: 6px;
    }}
    th, td {{
      border: 1px solid var(--border);
      padding: 8px;
      text-align: left;
      vertical-align: top;
    }}
    th {{ background: var(--surface); font-weight: 600; }}
    code, pre.evidence {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
    }}
    pre.evidence {{
      margin: 0 0 4px 0;
      padding: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 4px;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .meta {{ color: var(--muted); font-size: 11px; margin-top: 2px; }}
    .badge {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--surface);
    }}
    .risk-quantum_vulnerable {{ color: var(--vuln); border-color: var(--vuln); }}
    .risk-classical_weak {{ color: var(--weak); border-color: var(--weak); }}
    .risk-quantum_reduced_margin {{ color: var(--margin); border-color: var(--margin); }}
    .empty-note {{ color: var(--muted); font-style: italic; margin: 6px 0 0 0; }}
    ul {{ margin: 6px 0 0 18px; padding: 0; }}
    li {{ margin-bottom: 5px; }}
    @page {{ size: A4; margin: 14mm; }}
    @media print {{
      body {{ padding: 0; font-size: 11px; }}
      .no-print {{ display: none !important; }}
      .card, tr {{ break-inside: avoid; }}
      header {{ margin-bottom: 12px; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>PQC Migration Assessment Report</h1>
        <div class="subtitle">
          Project: <strong>{_esc(project["name"])}</strong> &middot;
          Scan ID: <code>{_esc(scan["id"])}</code> &middot;
          Generated: {_esc(report["generated_at"])}
        </div>
      </div>
      <button type="button" class="print-btn no-print" onclick="window.print()">
        Print / Save as PDF
      </button>
    </header>

    <div class="meta-grid">
      <div class="stat-box">
        <div class="stat-label">Archive</div>
        <div class="stat-value"><code>{_esc(scan["source_path"])}</code></div>
      </div>
      <div class="stat-box">
        <div class="stat-label">Scanner Version</div>
        <div class="stat-value"><code>v{_esc(scan["scanner_version"])}</code></div>
      </div>
      <div class="stat-box">
        <div class="stat-label">Scan Status</div>
        <div class="stat-value">{_esc(scan["status"])}</div>
      </div>
      <div class="stat-box">
        <div class="stat-label">Languages</div>
        <div class="stat-value">{_esc(languages_str)}</div>
      </div>
    </div>

    <section class="card">
      <h2>Summary (Code Findings vs Dependency Findings)</h2>
      <div class="meta-grid">
        <div class="stat-box">
          <div class="stat-label">Code Findings</div>
          <div class="stat-value">{summary["code_findings_count"]}</div>
        </div>
        <div class="stat-box">
          <div class="stat-label">Dependency Findings</div>
          <div class="stat-value">{summary["dependency_findings_count"]}</div>
        </div>
        <div class="stat-box">
          <div class="stat-label">Quantum Vulnerable (Code)</div>
          <div class="stat-value">{by_risk.get("quantum_vulnerable", 0)}</div>
        </div>
        <div class="stat-box">
          <div class="stat-label">Classical Weak (Code)</div>
          <div class="stat-value">{by_risk.get("classical_weak", 0)}</div>
        </div>
        <div class="stat-box">
          <div class="stat-label">Reduced Margin (Code)</div>
          <div class="stat-value">{by_risk.get("quantum_reduced_margin", 0)}</div>
        </div>
        <div class="stat-box">
          <div class="stat-label">No Known Quantum Risk (Code)</div>
          <div class="stat-value">{by_risk.get("no_known_quantum_risk", 0)}</div>
        </div>
      </div>
      <p class="meta">
        Code-finding statistics exclude dependency manifest findings.
        Hybrid guidance flagged on {summary["hybrid_required"]} code finding(s).
      </p>
    </section>

    {warnings_block}

    <section class="card">
      <h2>Code Findings ({summary["code_findings_count"]})</h2>
      {code_table}
    </section>

    <section class="card">
      <h2>Dependency Findings ({summary["dependency_findings_count"]})</h2>
      {dep_table}
    </section>

    <section class="card">
      <h2>Recommendations ({len(report["recommendations"])})</h2>
      {recs_table}
    </section>

    <section class="card">
      <h2>Known Limitations</h2>
      <ul>{limitations_items}</ul>
    </section>
  </div>
</body>
</html>
"""
