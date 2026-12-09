# DevSecOps Security Gate

Automated **Pull-Request Security & Secret Scanner** pipeline for CI/CD using **GitHub Actions, Python, Dockerized Semgrep, Dockerized TruffleHog, and `pip-audit`**.

This repository implements an automated DevSecOps policy gatekeeper (`scripts/security_gate.py`) that parses scanner JSON/SARIF logs, filters duplicate warnings, posts a consolidated summary directly in Pull Request comments, and enforces build-breaking guardrails on `CRITICAL` and `HIGH` severity vulnerabilities or leaked secrets before code is merged.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph CI["GitHub Actions Runner (ubuntu-latest)"]
        A[Git Push / Pull Request] --> B[Checkout & Setup Python 3.12]
        B --> C[Unit Tests: pytest]
        C --> D1[Dockerized TruffleHog: Secret Detection]
        C --> D2[Dockerized Semgrep: OWASP Top 10 SAST]
        C --> D3[pip-audit: Dependency SCA]
        D1 --> E[JSON / SARIF Reports]
        D2 --> E
        D3 --> E
        E --> F[Policy Gatekeeper: scripts/security_gate.py]
        F --> G[Deduplicate Warnings & Evaluate Policy]
        G --> H[Post / Update PR Comment & Step Summary]
        G -->|Critical / High > 0| I[Build Blocked - Exit 1]
        G -->|Clean| J[Build Passed - Exit 0]
    end
```

---

## Toolchain & Features

| Security Domain | Tool | Configuration / Behavior |
| :--- | :--- | :--- |
| **Secret Detection** | **Dockerized TruffleHog** (`trufflesecurity/trufflehog`) | Scans commits/files for verified (`CRITICAL`) and unverified (`HIGH`) hardcoded API keys and secrets; redacts raw secrets in reports |
| **SAST** | **Dockerized Semgrep** (`semgrep/semgrep`) | Runs `p/owasp-top-ten` & `p/security-code-review` rulesets (JSON & SARIF) |
| **SCA** | **pip-audit** | Audits Python dependencies against PyPI Advisory DB / OSV |
| **Policy Gatekeeper** | **Python CLI** (`scripts/security_gate.py`) | Parses Semgrep/TruffleHog/pip-audit logs, filters duplicate warnings, posts/updates GitHub PR comments, and exits `1` on Critical/High findings |
| **Containerization** | **Docker & Docker Compose** | `Dockerfile` + `docker-compose.yml` for reproducible local containerized scanning |

---

## Project Structure

```text
DevSecOps-Security-Gate/
├── .github/
│   └── workflows/
│       └── devsecops-pipeline.yml   # GitHub Actions PR & push workflow (Dockerized Semgrep + TruffleHog)
├── app/
│   ├── __init__.py
│   ├── vulnerable_sample.py         # Intentional OWASP A01/A02/A03/A07 & fake secret test bed
│   └── secure_sample.py             # Remediated reference implementation
├── scripts/
│   ├── __init__.py
│   └── security_gate.py             # Policy Gatekeeper CLI, dedup engine & PR comment poster
├── tests/
│   ├── __init__.py
│   └── test_security_gate.py        # Unit tests (Semgrep, TruffleHog, pip-audit, dedup, PR comments)
├── docs/                            # Terminal & PR summary screenshots
├── Dockerfile                       # Containerized Policy Gatekeeper image
├── docker-compose.yml               # Local Dockerized Semgrep + TruffleHog + Gatekeeper stack
├── .dockerignore
├── .gitignore
├── requirements.txt                 # Demo app dependencies (includes pinned CVEs for SCA testing)
├── requirements-dev.txt             # Dev & test toolchain (pytest, pip-audit)
└── README.md
```

---

## Setup Instructions

### Prerequisites
* **Python 3.10+** (tested on Python 3.12)
* **Docker** (optional, required for running Dockerized Semgrep & TruffleHog locally or via `docker compose`)

### 1. Clone & Create Virtual Environment
```bash
git clone https://github.com/Vikasks13/DevSecOps-Security-Gate.git
cd DevSecOps-Security-Gate

# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate

# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 2. Install Dependencies
```bash
pip install --upgrade pip
pip install -r requirements-dev.txt
```

### 3. Run Unit Tests
```bash
pytest tests/test_security_gate.py -v
```

---

## Local Scanning & Verification

### Option A: Run with Python + `pip-audit`
```bash
# Run SCA scan (requirements.txt intentionally pins older packages to verify blocking)
pip-audit -r requirements.txt -f json -o pip-audit-report.json || true

# Evaluate findings (deduplicates warnings and blocks on HIGH/CRITICAL with exit code 1)
python scripts/security_gate.py \
  --pip-audit pip-audit-report.json \
  --summary-file summary.md
```

### Option B: Run Dockerized Semgrep & TruffleHog Scanners
```bash
mkdir -p reports

# 1. Dockerized Semgrep SAST scan
docker run --rm -v "$(pwd):/src" semgrep/semgrep:latest \
  semgrep scan --config=p/owasp-top-ten --json --output=/src/reports/semgrep-report.json /src/app/vulnerable_sample.py || true

# 2. Dockerized TruffleHog secret scan
docker run --rm -v "$(pwd):/pwd" trufflesecurity/trufflehog:latest \
  filesystem /pwd/app/vulnerable_sample.py --json --no-update > reports/trufflehog-report.json || true

# 3. Evaluate combined reports via Policy Gatekeeper
python scripts/security_gate.py \
  --semgrep reports/semgrep-report.json \
  --trufflehog reports/trufflehog-report.json \
  --summary-file reports/summary.md
```

### Option C: Build & Run Gatekeeper Container
```bash
docker build -t devsecops-security-gate .
docker run --rm -v "$(pwd)/reports:/workspace/reports" devsecops-security-gate \
  --semgrep /workspace/reports/semgrep-report.json \
  --trufflehog /workspace/reports/trufflehog-report.json
```

---

## Policy Thresholds & PR Comment Integration

| Severity | Threshold | Action |
| :--- | :--- | :--- |
| **CRITICAL** | `0` | Blocks build (`Exit 1`) + flagged in PR comment & Step Summary |
| **HIGH** | `0` | Blocks build (`Exit 1`) + flagged in PR comment & Step Summary |
| **MEDIUM** | Advisory | Reported in console, Step Summary, and PR comment |
| **LOW** | Advisory | Reported in console, Step Summary, and PR comment |

When executed on a Pull Request in GitHub Actions with `--post-pr-comment` and `GITHUB_TOKEN`, `scripts/security_gate.py` deduplicates repeated findings and posts or updates a single consolidated security report comment on the PR.

---

## Screenshots

### 1. Gatekeeper Unit Tests & Clean Scan Pass (`Exit 0`)
![Gatekeeper Passed](docs/gatekeeper_passed.png)

### 2. Gatekeeper Blocking Vulnerable Code, Secrets & CVEs (`Exit 1` + Dedup)
![Gatekeeper Blocked](docs/gatekeeper_blocked.png)

### 3. Automated Pull Request Summary Comment Preview
![PR Summary Preview](docs/pr_summary_preview.png)
