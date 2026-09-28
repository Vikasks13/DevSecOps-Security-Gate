#!/usr/bin/env python3
"""
Policy Gatekeeper Script (scripts/security_gate.py)
DevSecOps Automated Quality Gatekeeper.

Parses native JSON and SARIF outputs from Semgrep (SAST) and pip-audit (SCA).
Aggregates findings into severity tiers (CRITICAL, HIGH, MEDIUM, LOW),
evaluates policy thresholds, and outputs formatted summaries for console and GitHub Actions ($GITHUB_STEP_SUMMARY).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    tool: str
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    message: str
    location: str


@dataclass
class GateResult:
    passed: bool
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    findings: List[Finding] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)


def normalize_severity(raw_severity: Optional[str]) -> str:
    """Normalize various tool severity strings into unified tiers."""
    if not raw_severity:
        return "HIGH"  # Default assumption for unclassified security vulnerabilities

    s = str(raw_severity).strip().upper()
    if s in {"CRITICAL", "BLOCKER"}:
        return "CRITICAL"
    if s in {"HIGH", "ERROR"}:
        return "HIGH"
    if s in {"MEDIUM", "MODERATE", "WARNING", "WARN"}:
        return "MEDIUM"
    if s in {"LOW", "INFO", "INFORMATIONAL", "NOTE"}:
        return "LOW"
    return "HIGH"


def parse_semgrep_report(filepath: Path) -> List[Finding]:
    """Parse Semgrep native JSON or SARIF report file."""
    findings: List[Finding] = []
    if not filepath.exists() or filepath.stat().st_size == 0:
        return findings

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        print(f"[WARN] Failed to parse Semgrep report '{filepath}': {exc}", file=sys.stderr)
        return findings

    # Check for SARIF structure
    if isinstance(data, dict) and "runs" in data:
        for run in data.get("runs", []):
            for result in run.get("results", []):
                rule_id = result.get("ruleId", "UNKNOWN")
                level = result.get("level", "error")
                msg = result.get("message", {}).get("text", "No message provided")
                locations = result.get("locations", [])
                loc_str = "unknown"
                if locations:
                    phys = locations[0].get("physicalLocation", {})
                    uri = phys.get("artifactLocation", {}).get("uri", "")
                    line = phys.get("region", {}).get("startLine", 0)
                    loc_str = f"{uri}:{line}" if uri else f"Line {line}"

                findings.append(
                    Finding(
                        tool="Semgrep (SARIF)",
                        rule_id=rule_id,
                        severity=normalize_severity(level),
                        message=msg.strip(),
                        location=loc_str,
                    )
                )
        return findings

    # Check for Semgrep Native JSON structure
    if isinstance(data, dict) and "results" in data:
        for item in data.get("results", []):
            rule_id = item.get("check_id", "UNKNOWN")
            extra = item.get("extra", {})
            raw_sev = extra.get("severity") or extra.get("metadata", {}).get("severity")
            msg = extra.get("message", "Semgrep detection")
            path = item.get("path", "unknown")
            line = item.get("start", {}).get("line", 0)
            loc_str = f"{path}:{line}"

            findings.append(
                Finding(
                    tool="Semgrep",
                    rule_id=rule_id,
                    severity=normalize_severity(raw_sev),
                    message=msg.strip(),
                    location=loc_str,
                )
            )

    return findings


def parse_pip_audit_report(filepath: Path) -> List[Finding]:
    """Parse pip-audit JSON report file."""
    findings: List[Finding] = []
    if not filepath.exists() or filepath.stat().st_size == 0:
        return findings

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        print(f"[WARN] Failed to parse pip-audit report '{filepath}': {exc}", file=sys.stderr)
        return findings

    # pip-audit can output:
    # 1. {"dependencies": [{"name": ..., "version": ..., "vulns": [...]}]}
    # 2. list of dependencies: [{"name": ..., "version": ..., "vulns": [...]}]
    dep_list: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        dep_list = data.get("dependencies", [])
    elif isinstance(data, list):
        dep_list = data

    for dep in dep_list:
        pkg = dep.get("name", "unknown")
        version = dep.get("version", "unknown")
        vulns = dep.get("vulns", [])
        for v in vulns:
            vid = v.get("id", "VULN")
            aliases = ", ".join(v.get("aliases", []))
            vuln_id = f"{vid} ({aliases})" if aliases else vid
            desc = v.get("description") or f"Vulnerability detected in {pkg} {version}"
            fix_versions = v.get("fix_versions", [])
            fix_str = f" [Fix in: {', '.join(fix_versions)}]" if fix_versions else ""
            raw_sev = v.get("severity") or "HIGH"  # Default known CVEs to HIGH if unspecified

            findings.append(
                Finding(
                    tool="pip-audit",
                    rule_id=vuln_id,
                    severity=normalize_severity(raw_sev),
                    message=(desc[:150] + "..." if len(desc) > 150 else desc) + fix_str,
                    location=f"{pkg}=={version}",
                )
            )

    return findings


def evaluate_policy(
    findings: List[Finding],
    fail_on_critical: bool = True,
    fail_on_high: bool = True,
) -> GateResult:
    """Enforce security gate policy based on aggregated finding severities."""
    crit_count = sum(1 for f in findings if f.severity == "CRITICAL")
    high_count = sum(1 for f in findings if f.severity == "HIGH")
    med_count = sum(1 for f in findings if f.severity == "MEDIUM")
    low_count = sum(1 for f in findings if f.severity == "LOW")

    reasons: List[str] = []
    passed = True

    if fail_on_critical and crit_count > 0:
        passed = False
        reasons.append(f"Blocked by policy: {crit_count} CRITICAL severity finding(s) detected.")

    if fail_on_high and high_count > 0:
        passed = False
        reasons.append(f"Blocked by policy: {high_count} HIGH severity finding(s) detected.")

    return GateResult(
        passed=passed,
        critical_count=crit_count,
        high_count=high_count,
        medium_count=med_count,
        low_count=low_count,
        findings=findings,
        reasons=reasons,
    )


def generate_console_summary(result: GateResult) -> str:
    """Generate human-readable summary for terminal output."""
    lines: List[str] = []
    lines.append("=" * 68)
    lines.append("        DEVSECOPS SECURITY GATEKEEPER EVALUATION REPORT        ")
    lines.append("=" * 68)
    lines.append(f" Status:   {'PASSED' if result.passed else 'FAILED (GATE BLOCKED)'}")
    lines.append(f" Critical: {result.critical_count}")
    lines.append(f" High:     {result.high_count}")
    lines.append(f" Medium:   {result.medium_count}")
    lines.append(f" Low:      {result.low_count}")
    lines.append("-" * 68)

    if result.reasons:
        lines.append(" Policy Violations:")
        for r in result.reasons:
            lines.append(f"  [X] {r}")
        lines.append("-" * 68)

    if result.findings:
        lines.append(f" Detailed Findings ({len(result.findings)} total):")
        for i, f in enumerate(result.findings, start=1):
            lines.append(f"  {i}. [{f.severity}] [{f.tool}] {f.rule_id}")
            lines.append(f"     Location: {f.location}")
            lines.append(f"     Details:  {f.message}")
        lines.append("-" * 68)
    else:
        lines.append(" No security vulnerabilities reported across scanned inputs.")
        lines.append("-" * 68)

    return "\n".join(lines)


def generate_markdown_summary(result: GateResult) -> str:
    """Format Markdown report for GitHub Step Summary ($GITHUB_STEP_SUMMARY)."""
    status_icon = "Passed" if result.passed else "Failed"
    title_badge = "Pass" if result.passed else "Fail"

    lines: List[str] = []
    lines.append(f"## DevSecOps Security Gate: {status_icon}")
    lines.append("")
    lines.append("| Severity | Count | Gate Policy |")
    lines.append("| :--- | :--- | :--- |")
    lines.append(f"| **CRITICAL** | {result.critical_count} | Must be 0 |")
    lines.append(f"| **HIGH** | {result.high_count} | Must be 0 |")
    lines.append(f"| **MEDIUM** | {result.medium_count} | Advisory |")
    lines.append(f"| **LOW** | {result.low_count} | Advisory |")
    lines.append("")

    if not result.passed:
        lines.append("### Policy Violations")
        for r in result.reasons:
            lines.append(f"- **Violation:** {r}")
        lines.append("")

    if result.findings:
        lines.append("### Vulnerability Details")
        lines.append("| Tool | Severity | Rule / CVE | Location | Description |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in result.findings:
            clean_msg = f.message.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {f.tool} | **{f.severity}** | `{f.rule_id}` | `{f.location}` | {clean_msg} |"
            )
        lines.append("")
    else:
        lines.append("All automated security scans passed with zero high/critical vulnerabilities.")
        lines.append("")

    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="DevSecOps Policy Gatekeeper: Evaluates SAST & SCA reports against severity thresholds."
    )
    parser.add_argument("--semgrep", type=str, help="Path to Semgrep JSON or SARIF report.")
    parser.add_argument("--pip-audit", type=str, help="Path to pip-audit JSON report.")
    parser.add_argument(
        "--summary-file",
        type=str,
        default=os.environ.get("GITHUB_STEP_SUMMARY"),
        help="Path to output markdown step summary file (defaults to $GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument(
        "--ignore-high",
        action="store_true",
        help="Do not block build on HIGH severity findings (default: block).",
    )
    parser.add_argument(
        "--ignore-critical",
        action="store_true",
        help="Do not block build on CRITICAL severity findings (default: block).",
    )

    args = parser.parse_args(argv)

    all_findings: List[Finding] = []

    if args.semgrep:
        semgrep_path = Path(args.semgrep)
        findings = parse_semgrep_report(semgrep_path)
        all_findings.extend(findings)

    if args.pip_audit:
        pip_path = Path(args.pip_audit)
        findings = parse_pip_audit_report(pip_path)
        all_findings.extend(findings)

    result = evaluate_policy(
        all_findings,
        fail_on_critical=not args.ignore_critical,
        fail_on_high=not args.ignore_high,
    )

    # Print terminal output
    print(generate_console_summary(result))

    # Write Markdown summary if configured
    if args.summary_file:
        try:
            summary_path = Path(args.summary_file)
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write(generate_markdown_summary(result) + "\n")
        except Exception as exc:
            print(f"[WARN] Unable to write summary file to '{args.summary_file}': {exc}", file=sys.stderr)

    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
