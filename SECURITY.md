# Security Policy

## Scope

This repository contains **design-phase security architecture deliverables** (threat models, architecture documents, decision records, diagrams, risk registers, and validation scripts) for the **Cloud-Hosted Telehealth Platform**. It does not host live clinical infrastructure or store real patient data (ePHI).

## Supported Versions

| Branch / Version | Supported |
| :--- | :---: |
| `main` (latest) | :white_check_mark: |

## Reporting a Vulnerability or Sensitive Data Exposure

If you discover a security issue in the repository's validation/build scripts, CI workflows, or notice any accidental exposure of sensitive information (credentials, tokens, personal data, or local filesystem metadata):

1. **Use GitHub Private Vulnerability Reporting:** Submit a private report via the **Security -> Advisories -> Report a vulnerability** tab on this repository.
2. **Do not** open a public GitHub issue for security vulnerabilities or suspected sensitive data leaks.
3. Include a clear description of the issue, affected file paths, and steps to reproduce.

### Response Expectations

- **Initial acknowledgment:** Within 72 hours.
- **Triage & remediation:** Confirmed issues are prioritized and patched promptly; reporters will be notified once a fix is merged.

## Automated Repository Security Controls

- **Consistency & Security Hygiene Audit (`scripts/audit_consistency.py`):** Runs on every push and pull request via GitHub Actions with least-privilege permissions (`contents: read`), verifying XML/XXE safety, path confinement, STRIDE/Risk Register parity, scrubbed Office metadata, and zero leaked local paths, roll numbers, or secrets.
- **GitHub Security Features:** Branch protection on `main`, Dependabot alerts and security updates, secret scanning (including push protection, non-provider patterns, and validity checks), and private vulnerability reporting.
