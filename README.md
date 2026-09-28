# DevSecOps Security Gate

Automated SAST, Secret Detection, SCA, and Policy Gatekeeper Pipeline for CI/CD.

This repository implements a production-grade DevSecOps security gate designed to enforce build-breaking guardrails on critical and high-severity security vulnerabilities before code is merged into production.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph CI["GitHub Actions Runner (ubuntu-latest)"]
        A[Git Push / Pull Request] --> B[Checkout & Setup Python]
        B --> C[Unit Tests: pytest]
        C --> D1[Secret Detection: TruffleHog]
        C --> D2[SAST: Semgrep OWASP Top 10]
        C --> D3[SCA: pip-audit PyPI DB]
        D1 --> E[Artifact Generation]
        D2 --> E
        D3 --> E
        E --> F[Policy Gatekeeper: security_gate.py]
        F -->|Violations > 0| G[Build Broken - Exit 1]
        F -->|Clean| H[Build Passed - Exit 0]
        F --> I[GitHub Actions Step Summary]
    end
```

---

## Toolchain Selection

| Security Domain | Tool | Configuration / Ruleset |
| :--- | :--- | :--- |
| **Secret Detection** | **TruffleHog** | Git-aware, verified high-entropy credential scanner (`--only-verified`) |
| **SAST** | **Semgrep** | `p/owasp-top-ten` & `p/security-code-review` rulesets |
| **SCA** | **pip-audit** | Audits Python dependencies against the official PyPI Advisory DB / OSV |
| **Policy Gatekeeper**| **Custom Script** | `scripts/security_gate.py` normalizes findings and halts builds on Critical/High |

---

## Project Structure

```
DevSecOps-Security-Gate/
├── .github/
│   └── workflows/
│       └── devsecops-pipeline.yml   # End-to-end GitHub Actions workflow
├── app/
│   ├── __init__.py
│   ├── vulnerable_sample.py         # Insecure test bed (OWASP A01, A02, A03, A07)
│   └── secure_sample.py             # Remediated reference implementation
├── scripts/
│   └── security_gate.py             # Policy Gatekeeper CLI & report parser
├── tests/
│   ├── __init__.py
│   └── test_security_gate.py        # Comprehensive test suite for gatekeeper
├── .gitignore                       # Standard ignore rules
├── requirements.txt                 # Application dependencies (includes demo SCA targets)
├── requirements-dev.txt             # Development and testing toolchain
└── README.md                        # Documentation and architecture guide
```

---

## Quickstart & Local Verification

### 1. Run Gatekeeper Unit Tests
```bash
pytest tests/test_security_gate.py -v
```

### 2. Run Software Composition Analysis (SCA)
```bash
pip-audit -r requirements.txt -f json -o pip-audit-report.json
```

### 3. Evaluate Policy Gatekeeper
```bash
python scripts/security_gate.py \
  --pip-audit pip-audit-report.json \
  --summary-file summary.md
```

### 4. Run SAST Scan (Semgrep)
```bash
semgrep scan --config=p/owasp-top-ten --json --output=semgrep-report.json app/
```

---

## Policy Thresholds

The policy gatekeeper enforces the following rules by default:

* **CRITICAL:** Threshold = `0` (Blocks build with `Exit 1`)
* **HIGH:** Threshold = `0` (Blocks build with `Exit 1`)
* **MEDIUM:** Advisory (Reported in terminal and GitHub Step Summary)
* **LOW:** Advisory (Reported in terminal and GitHub Step Summary)
