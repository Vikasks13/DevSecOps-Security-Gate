"""
Unit Test Suite for Policy Gatekeeper (scripts/security_gate.py).
Tests:
- Clean reports evaluate to exit code 0.
- High and Critical severity findings evaluate to exit code 1.
- Resilient handling of malformed or missing JSON/SARIF files.
- Markdown summary generation integrity.
"""

import json
from pathlib import Path
import pytest
from scripts.security_gate import (
    Finding,
    evaluate_policy,
    generate_console_summary,
    generate_markdown_summary,
    main,
    normalize_severity,
    parse_pip_audit_report,
    parse_semgrep_report,
)


@pytest.fixture
def tmp_dir(tmp_path: Path) -> Path:
    return tmp_path


def test_normalize_severity():
    assert normalize_severity("CRITICAL") == "CRITICAL"
    assert normalize_severity("blocker") == "CRITICAL"
    assert normalize_severity("ERROR") == "HIGH"
    assert normalize_severity("high") == "HIGH"
    assert normalize_severity("warning") == "MEDIUM"
    assert normalize_severity("info") == "LOW"
    assert normalize_severity("note") == "LOW"
    assert normalize_severity(None) == "HIGH"


def test_clean_reports_pass_gate(tmp_dir: Path):
    clean_semgrep = tmp_dir / "clean_semgrep.json"
    clean_semgrep.write_text(json.dumps({"results": []}), encoding="utf-8")

    clean_pip = tmp_dir / "clean_pip.json"
    clean_pip.write_text(json.dumps({"dependencies": []}), encoding="utf-8")

    exit_code = main(["--semgrep", str(clean_semgrep), "--pip-audit", str(clean_pip)])
    assert exit_code == 0


def test_semgrep_high_severity_triggers_exit_1(tmp_dir: Path):
    semgrep_vuln = tmp_dir / "semgrep_vuln.json"
    semgrep_vuln.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "python.lang.security.audit.sqli.sqli-formatted-string",
                        "path": "app/vulnerable_sample.py",
                        "start": {"line": 32},
                        "extra": {
                            "message": "User input directly formatted into SQL query string.",
                            "severity": "ERROR",
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    exit_code = main(["--semgrep", str(semgrep_vuln)])
    assert exit_code == 1


def test_semgrep_sarif_parsing(tmp_dir: Path):
    sarif_file = tmp_dir / "semgrep.sarif"
    sarif_file.write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "python.django.security.injection.sql",
                                "level": "error",
                                "message": {"text": "Potential SQL injection"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "app/vulnerable.py"},
                                            "region": {"startLine": 45},
                                        }
                                    }
                                ],
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    findings = parse_semgrep_report(sarif_file)
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].location == "app/vulnerable.py:45"


def test_pip_audit_vulnerability_triggers_exit_1(tmp_dir: Path):
    pip_vuln = tmp_dir / "pip_vuln.json"
    pip_vuln.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "jinja2",
                        "version": "2.11.2",
                        "vulns": [
                            {
                                "id": "PYSEC-2020-236",
                                "aliases": ["CVE-2020-28493"],
                                "description": "ReDoS vulnerability in Jinja2",
                                "fix_versions": ["2.11.3"],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    exit_code = main(["--pip-audit", str(pip_vuln)])
    assert exit_code == 1


def test_missing_and_malformed_reports_handled_gracefully(tmp_dir: Path):
    missing_file = tmp_dir / "does_not_exist.json"
    malformed_file = tmp_dir / "malformed.json"
    malformed_file.write_text("{ corrupt json: [", encoding="utf-8")

    empty_file = tmp_dir / "empty.json"
    empty_file.write_text("", encoding="utf-8")

    # None of these should crash unhandled; parser returns empty findings
    assert parse_semgrep_report(missing_file) == []
    assert parse_semgrep_report(malformed_file) == []
    assert parse_semgrep_report(empty_file) == []
    assert parse_pip_audit_report(missing_file) == []
    assert parse_pip_audit_report(malformed_file) == []
    assert parse_pip_audit_report(empty_file) == []

    # Invoking main with these should finish safely with exit 0 (since no vulns parsed)
    exit_code = main(["--semgrep", str(malformed_file), "--pip-audit", str(missing_file)])
    assert exit_code == 0


def test_markdown_summary_generation(tmp_dir: Path):
    summary_path = tmp_dir / "summary.md"
    findings = [
        Finding(
            tool="Semgrep",
            rule_id="hardcoded-jwt",
            severity="CRITICAL",
            message="Found hardcoded secret key.",
            location="app/vulnerable_sample.py:10",
        )
    ]
    result = evaluate_policy(findings)
    assert not result.passed
    assert result.critical_count == 1

    md = generate_markdown_summary(result)
    assert "DevSecOps Security Gate: Failed" in md
    assert "CRITICAL" in md
    assert "hardcoded-jwt" in md

    # Test writing via main
    vuln_file = tmp_dir / "crit.json"
    vuln_file.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "hardcoded-jwt",
                        "path": "app/vulnerable_sample.py",
                        "start": {"line": 10},
                        "extra": {"message": "Found hardcoded secret key.", "severity": "CRITICAL"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    exit_code = main(["--semgrep", str(vuln_file), "--summary-file", str(summary_path)])
    assert exit_code == 1
    assert summary_path.exists()
    content = summary_path.read_text(encoding="utf-8")
    assert "hardcoded-jwt" in content
