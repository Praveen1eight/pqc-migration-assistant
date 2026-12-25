"""
Tests for scan reports (JSON, CSV, and printable HTML):
- JSON report structure, code vs dependency separation, scanner version, and limitations
- CSV export, empty scan handling, and CSV formula injection neutralization
- Printable HTML export, separate code/dependency sections, print CSS, and HTML escaping
- 404 handling for missing scans
"""
from __future__ import annotations

import csv
import io
import zipfile
from uuid import uuid4

from starlette.testclient import TestClient


def _make_zip(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content.encode("utf-8"))
    return buf.getvalue()


def _create_project_and_scan(
    client: TestClient,
    *,
    project_name: str = "Report Test Project",
    files: dict[str, str],
) -> tuple[str, str]:
    proj_resp = client.post(
        "/api/v1/projects",
        json={"name": project_name, "description": "Synthetic repo for report tests"},
    )
    assert proj_resp.status_code == 201, proj_resp.text
    project_id = proj_resp.json()["id"]

    archive = _make_zip(files)
    scan_resp = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("repo.zip", archive, "application/zip")},
    )
    assert scan_resp.status_code == 201, scan_resp.text
    scan_id = scan_resp.json()["id"]
    return project_id, scan_id


def test_report_endpoints_return_404_for_missing_scan(client: TestClient) -> None:
    missing_id = str(uuid4())
    for suffix in ("json", "csv", "html"):
        resp = client.get(f"/api/v1/scans/{missing_id}/reports/{suffix}")
        assert resp.status_code == 404


def test_json_report_empty_scan(client: TestClient) -> None:
    _, scan_id = _create_project_and_scan(
        client,
        files={"readme.txt": "No Python crypto here.\n"},
    )

    resp = client.get(f"/api/v1/scans/{scan_id}/reports/json")
    assert resp.status_code == 200
    assert "application/json" in resp.headers.get("content-type", "")

    data = resp.json()
    assert data["scan"]["id"] == scan_id
    assert data["scan"]["scanner_version"]
    assert data["summary"]["total_findings"] == 0
    assert data["summary"]["code_findings_count"] == 0
    assert data["summary"]["dependency_findings_count"] == 0
    assert data["code_findings"] == []
    assert data["dependency_findings"] == []
    assert data["recommendations"] == []
    assert len(data["known_limitations"]) >= 3


def test_json_report_separates_code_and_dependency_findings(client: TestClient) -> None:
    _, scan_id = _create_project_and_scan(
        client,
        files={
            "app/auth.py": (
                "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                "import hashlib\n"
                "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                "digest = hashlib.sha256(b'hello').hexdigest()\n"
            ),
            "requirements.txt": "cryptography==42.0.0\npyjwt==2.8.0\n",
        },
    )

    resp = client.get(f"/api/v1/scans/{scan_id}/reports/json")
    assert resp.status_code == 200
    data = resp.json()

    assert data["scan"]["scanner_version"] == "0.3.0"
    assert len(data["code_findings"]) >= 2
    assert len(data["dependency_findings"]) >= 1
    assert data["summary"]["code_findings_count"] == len(data["code_findings"])
    assert data["summary"]["dependency_findings_count"] == len(data["dependency_findings"])
    assert data["summary"]["total_findings"] == (
        len(data["code_findings"]) + len(data["dependency_findings"])
    )
    # Code summary must exclude dependency findings
    assert sum(data["summary"]["by_risk_class"].values()) == len(data["code_findings"])
    assert all(f["operation"] != "dependency" for f in data["code_findings"])
    assert all(f["operation"] == "dependency" for f in data["dependency_findings"])
    assert len(data["recommendations"]) == data["summary"]["total_findings"]
    assert all(r["library_verified"] is False for r in data["recommendations"])

    # Forbidden wording must not appear in generated report metadata/limitations
    limitations_text = " ".join(data["known_limitations"]).lower()
    assert "safe" not in limitations_text
    assert "secure" not in limitations_text


def test_csv_report_empty_and_populated_with_formula_injection_guard(
    client: TestClient,
) -> None:
    # Empty scan -> header only, 0 data rows
    _, empty_scan_id = _create_project_and_scan(
        client,
        project_name="Empty CSV Project",
        files={"notes.txt": "plain text\n"},
    )
    empty_resp = client.get(f"/api/v1/scans/{empty_scan_id}/reports/csv")
    assert empty_resp.status_code == 200
    assert "text/csv" in empty_resp.headers.get("content-type", "")
    assert "attachment;" in empty_resp.headers.get("content-disposition", "")

    empty_rows = list(csv.DictReader(io.StringIO(empty_resp.text)))
    assert empty_rows == []

    # Scan with formula-injection payloads in project name, file path, and evidence
    _, vuln_scan_id = _create_project_and_scan(
        client,
        project_name="=CMD|' /C calc'!A0",
        files={
            "=evil_dir/app.py": (
                "import hashlib\n"
                "h = hashlib.md5(b'pw')\n"
            ),
            "+plus.py": (
                "import hashlib\n"
                "# @SUM(1+1)\n"
                "d = hashlib.sha1(b'@SUM(1+1)')\n"
            ),
            "requirements.txt": "pycryptodome==3.20.0\n",
        },
    )

    # Also insert a direct finding via DB? Let's verify both project_name & file_path
    # formula prefixes are guarded, and test the unit sanitizer directly for =, +, -, @, \t, \r
    csv_resp = client.get(f"/api/v1/scans/{vuln_scan_id}/reports/csv")
    assert csv_resp.status_code == 200
    rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
    assert len(rows) >= 3

    categories = {row["finding_category"] for row in rows}
    assert categories == {"code", "dependency"}
    file_paths = {row["file_path"] for row in rows}
    assert "'=evil_dir/app.py" in file_paths
    assert "'+plus.py" in file_paths

    for row in rows:
        assert row["scanner_version"] == "0.3.0"
        assert row["known_limitations"]
        # Formula-starting fields must be neutralized with leading single quote
        assert row["project_name"].startswith("'")
        if row["file_path"].lstrip().startswith(("=", "+", "-", "@")):
            assert False, f"Unescaped formula prefix in file_path: {row['file_path']!r}"


def test_csv_sanitizer_guards_all_formula_prefixes() -> None:
    from app.reports import sanitize_csv_cell

    for payload in (
        "=1+1",
        "+cmd|'/C calc'!A0",
        "-2+3",
        "@SUM(1+1)*cmd",
        "\t=1+1",
        "\r=1+1",
        "  =1+1",
    ):
        sanitized = sanitize_csv_cell(payload)
        assert sanitized.startswith("'"), f"Expected quote guard for {payload!r}, got {sanitized!r}"

    # Normal text stays untouched
    assert sanitize_csv_cell("SHA-256") == "SHA-256"
    assert sanitize_csv_cell("app/crypto.py") == "app/crypto.py"
    assert sanitize_csv_cell(None) == ""


def test_html_report_sections_print_css_and_xss_escaping(client: TestClient) -> None:
    xss_project = '<script>alert("proj")</script>'
    _, scan_id = _create_project_and_scan(
        client,
        project_name=xss_project,
        files={
            "app/crypto.py": (
                "import hashlib\n"
                "x = hashlib.md5(b'<script>alert(2)</script>')\n"
                "y = hashlib.sha1(b'<img src=x onerror=alert(1)>')\n"
            ),
            "requirements.txt": "cryptography==42.0.0\n",
        },
    )

    resp = client.get(f"/api/v1/scans/{scan_id}/reports/html")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")

    html_body = resp.text
    assert "@media print" in html_body
    assert "Code Findings" in html_body
    assert "Dependency Findings" in html_body
    assert "Recommendations" in html_body
    assert "Known Limitations" in html_body
    assert "0.3.0" in html_body

    # Escaped scanned content must appear escaped, never raw executable tags/handlers
    assert "<script>alert(" not in html_body
    assert "<img src=x onerror=" not in html_body
    assert "&lt;script&gt;alert(&quot;proj&quot;)&lt;/script&gt;" in html_body
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html_body
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_body


def test_html_report_empty_scan(client: TestClient) -> None:
    _, scan_id = _create_project_and_scan(
        client,
        project_name="Clean Empty Repo",
        files={"main.py": "print('hello world')\n"},
    )

    resp = client.get(f"/api/v1/scans/{scan_id}/reports/html")
    assert resp.status_code == 200
    html_body = resp.text
    assert "Code Findings" in html_body
    assert "Dependency Findings" in html_body
    assert "Recommendations" in html_body
    assert "Known Limitations" in html_body
    assert "No code findings detected" in html_body
    assert "No dependency findings detected" in html_body
