#!/usr/bin/env python3
"""
Policy Gatekeeper Script (scripts/security_gate.py)
DevSecOps Automated Quality Gatekeeper.

Parses JSON/SARIF outputs from Semgrep (SAST), TruffleHog (Secret Detection),
and pip-audit (SCA). Filters duplicate warnings, enforces Critical/High build-failure
thresholds, writes console & GitHub Step Summaries, and optionally posts findings
directly as Pull Request comments.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PR_COMMENT_MARKER = "<!-- devsecops-security-gate -->"
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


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
    duplicates_filtered: int = 0


def normalize_severity(raw_severity: Optional[str]) -> str:
    """Normalize various tool severity strings into unified tiers."""
    if not raw_severity:
        return "HIGH"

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


def _mask_secret(raw: str) -> str:
    """Mask secret values before printing or posting to PR comments."""
    cleaned = raw.strip()
    if len(cleaned) <= 8:
        return "***"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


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

    # SARIF structure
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

    # Semgrep Native JSON structure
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


def _extract_trufflehog_location(item: Dict[str, Any]) -> str:
    """Extract file:line location from TruffleHog SourceMetadata across Git/Filesystem modes."""
    data = item.get("SourceMetadata", {}).get("Data", {})
    for source_key in ("Filesystem", "Git", "Github", "Gitlab"):
        meta = data.get(source_key)
        if isinstance(meta, dict):
            file_path = meta.get("file") or meta.get("repository") or "unknown"
            line = meta.get("line") or 0
            return f"{file_path}:{line}" if line else str(file_path)
    return "unknown"


def parse_trufflehog_report(filepath: Path) -> List[Finding]:
    """Parse TruffleHog v3 JSON (NDJSON lines or JSON array) report file."""
    findings: List[Finding] = []
    if not filepath.exists() or filepath.stat().st_size == 0:
        return findings

    try:
        raw_text = filepath.read_text(encoding="utf-8").strip()
    except Exception as exc:
        print(f"[WARN] Failed to read TruffleHog report '{filepath}': {exc}", file=sys.stderr)
        return findings

    if not raw_text:
        return findings

    records: List[Dict[str, Any]] = []
    if raw_text.startswith("["):
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, list):
                records = [r for r in parsed if isinstance(r, dict)]
        except Exception as exc:
            print(f"[WARN] Failed to parse TruffleHog JSON array '{filepath}': {exc}", file=sys.stderr)
            return findings
    else:
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    records.append(obj)
            except Exception as exc:
                print(f"[WARN] Skipping malformed TruffleHog JSON line in '{filepath}': {exc}", file=sys.stderr)

    for item in records:
        detector = item.get("DetectorName") or item.get("DetectorType") or "SecretDetector"
        verified = bool(item.get("Verified", False))
        severity = "CRITICAL" if verified else "HIGH"
        loc_str = _extract_trufflehog_location(item)
        redacted = item.get("Redacted") or _mask_secret(str(item.get("Raw", "")))
        status_label = "verified live credential" if verified else "potential hardcoded secret"

        findings.append(
            Finding(
                tool="TruffleHog",
                rule_id=f"trufflehog.{str(detector).lower()}",
                severity=severity,
                message=f"Detected {status_label} ({detector}, redacted: {redacted}).",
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
            raw_sev = v.get("severity") or "HIGH"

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


def deduplicate_findings(findings: List[Finding]) -> Tuple[List[Finding], int]:
    """
    Filter duplicate warnings across scanners or repeated scan passes.
    Deduplicates by normalized (tool_family, rule_id, location), retaining the highest severity.
    """
    unique_map: Dict[Tuple[str, str, str], Finding] = {}
    duplicates = 0

    for f in findings:
        tool_family = f.tool.split(" ")[0].strip().lower()
        norm_loc = f.location.replace("\\", "/").lstrip("./").lower()
        key = (tool_family, f.rule_id.strip().lower(), norm_loc)

        existing = unique_map.get(key)
        if existing is None:
            unique_map[key] = f
        else:
            duplicates += 1
            if SEVERITY_RANK.get(f.severity, 9) < SEVERITY_RANK.get(existing.severity, 9):
                unique_map[key] = f

    deduped = sorted(
        unique_map.values(),
        key=lambda item: (SEVERITY_RANK.get(item.severity, 9), item.tool, item.location, item.rule_id),
    )
    return deduped, duplicates


def evaluate_policy(
    findings: List[Finding],
    fail_on_critical: bool = True,
    fail_on_high: bool = True,
    deduplicate: bool = True,
) -> GateResult:
    """Enforce security gate policy based on deduplicated finding severities."""
    if deduplicate:
        processed_findings, dup_count = deduplicate_findings(findings)
    else:
        processed_findings, dup_count = list(findings), 0

    crit_count = sum(1 for f in processed_findings if f.severity == "CRITICAL")
    high_count = sum(1 for f in processed_findings if f.severity == "HIGH")
    med_count = sum(1 for f in processed_findings if f.severity == "MEDIUM")
    low_count = sum(1 for f in processed_findings if f.severity == "LOW")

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
        findings=processed_findings,
        reasons=reasons,
        duplicates_filtered=dup_count,
    )


def generate_console_summary(result: GateResult) -> str:
    """Generate human-readable summary for terminal output."""
    lines: List[str] = []
    lines.append("=" * 68)
    lines.append("        DEVSECOPS SECURITY GATEKEEPER EVALUATION REPORT        ")
    lines.append("=" * 68)
    lines.append(f" Status:     {'PASSED' if result.passed else 'FAILED (GATE BLOCKED)'}")
    lines.append(f" Critical:   {result.critical_count}")
    lines.append(f" High:       {result.high_count}")
    lines.append(f" Medium:     {result.medium_count}")
    lines.append(f" Low:        {result.low_count}")
    lines.append(f" Duplicates: {result.duplicates_filtered} filtered")
    lines.append("-" * 68)

    if result.reasons:
        lines.append(" Policy Violations:")
        for r in result.reasons:
            lines.append(f"  [X] {r}")
        lines.append("-" * 68)

    if result.findings:
        lines.append(f" Detailed Findings ({len(result.findings)} unique):")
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
    """Format Markdown report for GitHub Step Summary and PR Comments."""
    status_label = "Passed" if result.passed else "Failed"

    lines: List[str] = []
    lines.append(PR_COMMENT_MARKER)
    lines.append(f"## DevSecOps Security Gate: {status_label}")
    lines.append("")
    if result.duplicates_filtered > 0:
        lines.append(
            f"> **Deduplication:** Filtered **{result.duplicates_filtered}** duplicate warning(s); "
            f"showing **{len(result.findings)}** unique finding(s)."
        )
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
        lines.append("### Vulnerability & Secret Findings")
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


def _resolve_pr_number(explicit_pr: Optional[int], event_path: Optional[str]) -> Optional[int]:
    """Resolve pull request number from CLI flag or GitHub Actions event JSON."""
    if explicit_pr is not None:
        return explicit_pr
    if not event_path:
        return None
    p = Path(event_path)
    if not p.exists():
        return None
    try:
        payload = json.loads(p.read_text(encoding="utf-8"))
        pr = payload.get("pull_request") or payload.get("issue") or {}
        num = pr.get("number") or payload.get("number")
        return int(num) if num is not None else None
    except Exception:
        return None


def post_pr_comment(
    markdown_body: str,
    repo: Optional[str] = None,
    pr_number: Optional[int] = None,
    token: Optional[str] = None,
    api_base: str = "https://api.github.com",
) -> bool:
    """
    Post or update a clean security findings comment on a GitHub Pull Request.
    Updates any existing comment containing `PR_COMMENT_MARKER` to avoid PR noise.
    """
    gh_token = token or os.environ.get("GITHUB_TOKEN")
    gh_repo = repo or os.environ.get("GITHUB_REPOSITORY")
    resolved_pr = _resolve_pr_number(pr_number, os.environ.get("GITHUB_EVENT_PATH"))

    if not gh_token or not gh_repo or not resolved_pr:
        print(
            "[INFO] Skipping PR comment (requires GITHUB_TOKEN, GITHUB_REPOSITORY, and PR context).",
            file=sys.stderr,
        )
        return False

    headers = {
        "Authorization": f"Bearer {gh_token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "devsecops-security-gate",
    }

    comments_url = f"{api_base.rstrip('/')}/repos/{gh_repo}/issues/{resolved_pr}/comments"
    existing_comment_id: Optional[int] = None

    try:
        req = urllib.request.Request(comments_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            existing_comments = json.loads(resp.read().decode("utf-8"))
        if isinstance(existing_comments, list):
            for c in existing_comments:
                if PR_COMMENT_MARKER in (c.get("body") or ""):
                    existing_comment_id = c.get("id")
                    break
    except Exception as exc:
        print(f"[WARN] Could not list existing PR comments: {exc}", file=sys.stderr)

    payload = json.dumps({"body": markdown_body}).encode("utf-8")
    if existing_comment_id:
        target_url = f"{api_base.rstrip('/')}/repos/{gh_repo}/issues/comments/{existing_comment_id}"
        method = "PATCH"
    else:
        target_url = comments_url
        method = "POST"

    try:
        req = urllib.request.Request(target_url, data=payload, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except urllib.error.URLError as exc:
        print(f"[WARN] Failed to post PR comment: {exc}", file=sys.stderr)
        return False


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="DevSecOps Policy Gatekeeper: Evaluates SAST, Secret Detection & SCA reports."
    )
    parser.add_argument("--semgrep", type=str, help="Path to Semgrep JSON or SARIF report.")
    parser.add_argument("--trufflehog", type=str, help="Path to TruffleHog JSON/NDJSON report.")
    parser.add_argument("--pip-audit", type=str, help="Path to pip-audit JSON report.")
    parser.add_argument(
        "--summary-file",
        type=str,
        default=os.environ.get("GITHUB_STEP_SUMMARY"),
        help="Path to output markdown step summary file (defaults to $GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument(
        "--post-pr-comment",
        action="store_true",
        help="Post or update the consolidated security summary as a GitHub Pull Request comment.",
    )
    parser.add_argument("--repo", type=str, default=None, help="GitHub repo (owner/name) override.")
    parser.add_argument("--pr-number", type=int, default=None, help="Pull Request number override.")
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
        all_findings.extend(parse_semgrep_report(Path(args.semgrep)))

    if args.trufflehog:
        all_findings.extend(parse_trufflehog_report(Path(args.trufflehog)))

    if args.pip_audit:
        all_findings.extend(parse_pip_audit_report(Path(args.pip_audit)))

    result = evaluate_policy(
        all_findings,
        fail_on_critical=not args.ignore_critical,
        fail_on_high=not args.ignore_high,
    )

    print(generate_console_summary(result))

    md_summary = generate_markdown_summary(result)

    if args.summary_file:
        try:
            summary_path = Path(args.summary_file)
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write(md_summary + "\n")
        except Exception as exc:
            print(f"[WARN] Unable to write summary file to '{args.summary_file}': {exc}", file=sys.stderr)

    if args.post_pr_comment:
        post_pr_comment(
            md_summary,
            repo=args.repo,
            pr_number=args.pr_number,
        )

    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
