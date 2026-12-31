# Cloud-Hosted Telehealth Platform — Secure Software Design & Development (SSDD) Architecture

## 1. Clinical Scenario Summary

This repository contains the design-phase security architecture deliverables for a cloud-hosted **Telehealth Platform** providing:

- **Appointment Scheduling** (booking, rescheduling, cancellation, clinical triage routing)
- **Live Video Consultations** (encrypted real-time audio/video between patients and licensed clinicians)
- **Electronic Prescribing (e-Prescriptions)** (cryptographically signed, tamper-evident prescription workflows)
- **Electronic Health Records (EHR)** (longitudinal patient records, clinical encounter notes, lab/imaging attachments, and immutable audit trails)

The platform serves two primary client surfaces—a **Patient Mobile App** and a **Doctor Web Portal**—backed by a serverless/PaaS cloud architecture handling electronic Protected Health Information (**ePHI**).

> **Scope Constraint:** This is strictly a design-phase security architecture engagement (no application source code and no live cloud deployment). All outputs are engineering design deliverables with deterministic end-to-end traceability.

---

## 2. Core Conflicting Requirements

| Conflict ID | Tension | Architectural Resolution Strategy |
| :--- | :--- | :--- |
| **CR-01** | **Patient Privacy vs. Emergency Doctor Access** — Strict least-privilege RBAC/ABAC vs. time-critical, life-saving emergency record access | Controlled **Break-Glass** workflow: mandatory structured emergency reason code + **NIST AAL3** hardware MFA step-up + 30-minute single-patient scoped JWT + fail-closed synchronous **S3 Object Lock (WORM)** audit write + automated **< 60s Privacy Officer alert**. |
| **CR-02** | **High Availability vs. Low Cloud Budget** — Resilient clinical availability without expensive multi-region active-active infrastructure | **AWS Single-Region Multi-AZ** serverless/PaaS architecture (~$250–$400/month at 500 consultations/month) paired with a **3-tier graceful degradation** model prioritizing emergency/EHR read continuity and core clinical workflows. |
| **CR-03** | **Easy Login for Elderly Patients vs. Strong Authentication** — Eliminating password fatigue and lockout friction for elderly patients without weakening ePHI protection | **Persona-split adaptive authentication**: **NIST AAL2** synced passkeys/biometrics with a strictly rate-limited recovery/fallback path for patients; **NIST AAL3** phishing-resistant hardware MFA enforced for clinicians and administrators. |

---

## 3. Reference Standards & Cloud Reference Stack

### Reference Standards

| Domain | Standard / Model | Architectural Role |
| :--- | :--- | :--- |
| **Healthcare Compliance** | HIPAA Security Rule (45 CFR Part 164 Subpart C) | ePHI confidentiality/integrity/availability, Business Associate Agreements (BAAs), 6-year immutable audit retention, emergency access procedures |
| **Application Security** | OWASP ASVS 5.0.0 (Level 2) | Verification baseline for authentication, session management, access control, cryptography, API security, and logging |
| **Digital Identity & Auth** | NIST SP 800-63-4 / SP 800-63B-4 | Synced passkeys, AAL2 patient authentication, AAL3 hardware-backed clinician/admin authentication |
| **Security Design Principles** | Saltzer & Schroeder (1975) | Foundational architectural principles (`SDP-01`–`SDP-07`), including fail-safe defaults, least privilege, complete mediation, and psychological acceptability |
| **Data Integrity Model** | Clark-Wilson Integrity Model | Constrained Data Items (CDIs), Transformation Procedures (TPs), Integrity Verification Procedures (IVPs), and separation of duties for e-Prescriptions |

### Cloud Reference Stack (Cloud-Agnostic Design, AWS Reference Implementation)

| Architectural Layer | AWS Reference Service | Security & Resilience Function |
| :--- | :--- | :--- |
| **Edge & Perimeter** | Amazon CloudFront + AWS WAF | TLS 1.3 termination, DDoS mitigation, OWASP managed rules, API rate limiting |
| **API Entry & Mediation** | Amazon API Gateway | Central authentication enforcement, request schema validation, throttling, JWT verification |
| **Application Compute** | AWS Lambda / Amazon ECS Fargate | Stateless, auto-scaling clinical microservices deployed across Multi-AZ |
| **Relational EHR Store** | Amazon RDS for PostgreSQL (Multi-AZ) | Encrypted transactional storage for patient profiles, EHR records, appointments, and e-Prescriptions with automatic failover |
| **Immutable Audit & Attachments** | Amazon S3 (Object Lock — WORM Compliance Mode) | Tamper-proof 6-year HIPAA audit log archival and encrypted clinical document storage |
| **Cryptography & Secrets** | AWS KMS + AWS Secrets Manager | Envelope encryption with CMKs, digital signing keys, automated credential rotation |
| **Identity Provider** | Amazon Cognito | Persona-split federation/authentication supporting NIST AAL2 synced passkeys and AAL3 MFA |
| **Real-Time Video (BAA)** | Amazon Chime SDK (under AWS BAA) | HIPAA-eligible, end-to-end encrypted audio/video consultation sessions with ephemeral media tokens |

---

## 4. Workspace Structure & Deliverables

| Path | Purpose | Status |
| :--- | :--- | :--- |
| [README.md](README.md) | Project overview, deliverables inventory, traceability counters, Viva talking points, and changelog | Finalized |
| [docs/architecture_document.pdf](docs/architecture_document.pdf) | Master Security Architecture Document (Sections 1–8, formatted PDF submission) | Final |
| [docs/architecture_document.docx](docs/architecture_document.docx) | Master Security Architecture Document (Sections 1–8, formatted Word source with live TOC & 7 figures) | Final |
| [docs/decision_log.pdf](docs/decision_log.pdf) | 5 Formal Architectural Decision Records (`ADR-01`–`ADR-05`, formatted PDF submission) | Final |
| [docs/decision_log.docx](docs/decision_log.docx) | 5 Formal Architectural Decision Records (`ADR-01`–`ADR-05`, formatted Word source with live TOC) | Final |
| [diagrams/uml_misuse_cases.drawio](diagrams/uml_misuse_cases.drawio) | UML Misuse Case Diagram source (`STKH-01`–`04`, `UC-01`–`08`, `MUC-01`–`10`, `REQ-01`–`16`) | Final |
| [diagrams/uml_misuse_cases.png](diagrams/uml_misuse_cases.png) | Solid-white high-resolution export of UML Misuse Case Diagram | Final |
| [diagrams/dfd_level1.drawio](diagrams/dfd_level1.drawio) | Level 1 DFD source (`EXT-1`–`5`, `P1`–`P6`, `DS1`–`DS4`, `TB-01`–`TB-05`, `F1`–`F22`) | Final |
| [diagrams/dfd_level1.png](diagrams/dfd_level1.png) | Solid-white high-resolution export of Level 1 DFD | Final |
| [diagrams/aws_deployment.drawio](diagrams/aws_deployment.drawio) | Single-Region Multi-AZ AWS VPC Deployment Diagram source (`CR-02`: ~$316/mo, `1× NAT Gateway`) | Final |
| [diagrams/aws_deployment.png](diagrams/aws_deployment.png) | Solid-white high-resolution export of AWS Deployment Diagram | Final |
| [diagrams/break_glass_sequence.drawio](diagrams/break_glass_sequence.drawio) | `CR-01` Break-Glass Emergency Override UML Sequence Diagram source | Final |
| [diagrams/break_glass_sequence.png](diagrams/break_glass_sequence.png) | Solid-white high-resolution export of Break-Glass Sequence Diagram | Final |
| [diagrams/attack_tree.drawio](diagrams/attack_tree.drawio) | Attack Tree source — Unauthorized Mass Exfiltration of ePHI (`>= 500` Records) | Final |
| [diagrams/attack_tree.png](diagrams/attack_tree.png) | Solid-white high-resolution export of Attack Tree | Final |
| [threat-model/telehealth_threat_model.json](threat-model/telehealth_threat_model.json) | OWASP Threat Dragon v2.6.2 (AntV X6) model with 100% DFD, STRIDE-per-Element & severity parity (`TM-01`–`TM-20`) | Final (v2.6.2) |
| [threat-model/telehealth_threat_model_report.pdf](threat-model/telehealth_threat_model_report.pdf) | OWASP Threat Dragon v2.6.2 exported PDF threat report | Final |
| [threat-model/telehealth_threat_model.png](threat-model/telehealth_threat_model.png) | Solid-white high-resolution export of Threat Dragon v2.6.2 STRIDE diagram | Final |
| [risk-register/risk_register.xlsx](risk-register/risk_register.xlsx) | Formatted 3-tab Excel Risk Register (`Scoring_Rubric`, `Risk_Register`, `Risk_Heatmap`, 152 live formulas & CF) | Final |
| [risk-register/risk_register.csv](risk-register/risk_register.csv) | Machine-readable evaluated CSV mirror of `RISK-01`–`RISK-20` (100% Threat Dragon parity) | Final |
| [risk-register/risk_heatmap.png](risk-register/risk_heatmap.png) | Clean white-bordered export of Inherent vs. Residual 5×5 Risk Heatmaps | Final |

---

## 5. Phase Progress Checklist

- [x] **Phase 0:** Workspace Scaffolding & Initial `README.md`
- [x] **Phase 1:** Requirements Engineering, Stakeholders, Misuse Cases & Security Requirements (`STKH-01`–`STKH-04`, `MUC-01`–`MUC-10`, `REQ-01`–`REQ-16`)
- [x] **Phase 2:** Architecture Design, Trust Boundaries, Trade-Offs & Native `.drawio` Diagrams (`TB-01`–`TB-05`, `dfd_level1.drawio`, `aws_deployment.drawio`, `break_glass_sequence.drawio`)
- [x] **Phase 3:** STRIDE Threat Modeling, OWASP Threat Dragon v2 JSON & Attack Tree (`TM-01`–`TM-20`, `telehealth_threat_model.json`, `attack_tree.drawio`)
- [x] **Phase 4:** Quantified Excel Risk Register (`RISK-01`–`RISK-20`, `risk_register.xlsx` with 3 formatted tabs, live formulas & conditional formatting)
- [x] **Phase 5:** Secure Design Principles, Clark-Wilson e-Prescription Integrity & 5 Formal ADRs (`SDP-01`–`SDP-07`, `ADR-01`–`ADR-05`, `decision_log.md`)
- [x] **Phase 6:** Security Verification Plan, Master End-to-End Traceability Matrix & Automated Consistency Audit (`audit_consistency.py` — **100% Complete, 0 Errors**)

---

## 6. Traceability Summary Table

| Artifact Category | ID Range | Target Count | Current Count | Status |
| :--- | :--- | :---: | :---: | :--- |
| Stakeholders | `STKH-01` – `STKH-04` | 4 | 4 | Complete |
| Misuse Cases | `MUC-01` – `MUC-10` | 10 | 10 | Complete |
| Security Requirements | `REQ-01` – `REQ-16` | 16 | 16 | Complete |
| Trust Boundaries | `TB-01` – `TB-05` | 5 | 5 | Complete |
| STRIDE Threats | `TM-01` – `TM-20` | 20 | 20 | Complete |
| Risk Register Entries | `RISK-01` – `RISK-20` | 20 | 20 | Complete |
| Secure Design Principles | `SDP-01` – `SDP-07` | 7 | 7 | Complete |
| Architecture Decision Records | `ADR-01` – `ADR-05` | 5 | 5 | Complete |
| Native `.drawio` Diagrams | 5 diagrams | 5 | 5 | Complete |
| Threat Dragon v2 Model | 1 `.json` model | 1 | 1 | Complete |
| Excel Risk Register | 1 `.xlsx` + 1 `.csv` | 2 | 2 | Complete |

### Risk Reduction Summary (`RISK-01`–`RISK-20`, 100% Threat Dragon Parity)

| Severity Level | Score Range | Inherent Count | Residual Count | Risk Reduction |
| :--- | :---: | :---: | :---: | :--- |
| **Critical** | `16 – 25` | 4 | 0 | **-100%** (All Critical risks mitigated to Low) |
| **High** | `10 – 15` | 11 | 0 | **-100%** (10 reduced to Low; `RISK-07` reduced to Medium) |
| **Medium** | `5 – 9` | 5 | 1 | **-80%** (`RISK-07` Break-Glass insider intent `2×3=6`; rare full-region outage accepted separately under `CR-02`) |
| **Low** | `1 – 4` | 0 | 19 | **95% of all risks** reduced to Low residual baseline |
| **Total** | `1 – 25` | **20** (Sum: `246`) | **20** (Sum: `66`) | **All 15 Critical & High risks reduced to Low/Medium (15 → 0); 73.2% aggregate score reduction (`RISK-07` single Medium)** |

---

## 7. Changelog

| Phase | Date | Summary of Changes |
| :--- | :--- | :--- |
| **Phase 0** | 2026-12-25 | Scaffolded clean workspace directories (`docs/`, `diagrams/`, `threat-model/`, `risk-register/`, `scripts/`) and initialized `README.md` with clinical scenario summary, CR-01–CR-03 trade-offs, reference standards, AWS stack table, Phase 0–6 progress checklist, zeroed traceability counters, and changelog. |
| **Phase 1** | 2026-12-25 | Created `docs/architecture_document.md` (Section 1: System Overview & `CR-01`–`CR-03` Resolutions; Section 2: `STKH-01`–`STKH-04`, `REQ-01`–`REQ-16` citing OWASP ASVS 5.0.0 / HIPAA / NIST SP 800-63B-4, and `MUC-01`–`MUC-10` with full traceability). Generated native uncompressed XML diagram `diagrams/uml_misuse_cases.drawio` and updated `README.md`. |
| **Phase 2** | 2026-12-25 | Appended Section 3 (System Architecture, DFD Level 1 inventory `EXT-1`–`5`, `P1`–`P6`, `DS1`–`DS4`, `TB-01`–`TB-05`, `F1`–`F22`) and Section 4 (`CR-01` Break-Glass workflow, `CR-02` 3-Tier Graceful Degradation + itemized ~$316/mo AWS Cost Table, `CR-03` Persona-Split Adaptive Auth Matrix) to `docs/architecture_document.md`. Generated three native uncompressed XML diagrams (`dfd_level1.drawio`, `aws_deployment.drawio`, `break_glass_sequence.drawio`) and updated `README.md`. |
| **Phase 3** | 2026-12-25 | Executed boundary-level STRIDE across `TB-01`–`TB-05` (`TM-01`–`TM-20`: 4 Critical, 11 High, 5 Medium, 0 Low; all 6 STRIDE categories). Created `threat-model/telehealth_threat_model.json` (OWASP Threat Dragon v2.6.2 AntV X6 with 100% DFD parity and `hasOpenThreats: false`), generated native XML `diagrams/attack_tree.drawio` (`>= 500` ePHI records with `AND`/`OR` gates and `[BLOCKED: REQ-xx]` cut-offs), appended Section 5 to `docs/architecture_document.md`, and updated `README.md`. |
| **Phase 4** | 2026-12-25 | Created and executed `scripts/build_risk_register.py` (`openpyxl`) generating formatted 3-tab `risk-register/risk_register.xlsx` (`Scoring_Rubric`, `Risk_Register`, `Risk_Heatmap` with live `=G2*H2`, `=N2*O2`, `IF`, `COUNTIF`, and `COUNTIFS` formulas + conditional formatting) and `risk-register/risk_register.csv`. Verified 20/20 Threat Dragon parity and strict `ADR-05` mapping for all availability/DoS risks; Inherent (`4 Critical, 11 High, 5 Medium, 0 Low`, sum `246`) reduced to Residual (`0 Critical, 0 High, 1 Medium, 19 Low`, sum `66`, `73.2%` score reduction; `RISK-07` single Medium). Updated `README.md`. |
| **Phase 5** | 2026-12-26 | Appended Section 6 (7 Saltzer & Schroeder principles `SDP-01`–`SDP-07` pinned to AWS components + formal Clark-Wilson 1987 e-Prescription integrity model: CDIs, UDIs, `TP-1`–`TP-3`, `IVP-1`–`IVP-2`, Separation of Duty) to `docs/architecture_document.md`. Created `docs/decision_log.md` with 5 formal ADRs (`ADR-01`–`ADR-05`, each with 2 realistic rejected alternatives, trade-offs, and traceability IDs), synchronized `risk_register.xlsx`/`risk_register.csv` ADR mappings (`ADR-01`–`ADR-05`), and updated `README.md`. |
| **Phase 6** | 2026-12-26 | Appended Section 7 (Security Verification Plan: `VER-01`–`VER-07`) and Section 8 (Master End-to-End Traceability Matrix with 100% coverage across all IDs) to `docs/architecture_document.md`. Created and executed `scripts/audit_consistency.py` verifying 0 errors across all 5 `.drawio` XML files, Threat Dragon v2.6.2 parity, Excel formulas/severities, and ADR references. Finalized `README.md` with Viva Talking Points. |
| **Post-Audit Polish** | 2026-12-27 | Patched `threat-model/telehealth_threat_model.json` for native OWASP Threat Dragon v2.6.2 compatibility (0 `"Data Flow"` labels, restored `f1`/`TM-01`, wrapped node text, clean `F22` routing around `DS3`). Upgraded all 5 `.drawio` diagrams with explicit `background="#ffffff"`, high-contrast light pastel palettes (`fontColor=#111827`), opaque edge label backgrounds (`labelBackgroundColor=#ffffff`), untangled UML misuse routing, widened DFD boundary corridors, fixed Attack Tree Vector 3 `AND` gate (`3A` + `3B` only, with `TM-13` WORM as a post-exfiltration non-repudiation callout), routed `P5`/`P6` egress strictly through `1× NAT Gateway` plus explicit Compute → VPC Endpoint paths in `aws_deployment.drawio`, routed Break-Glass Steps 1/2/12 strictly through API Gateway `P1`, and verified 100% `~$316/mo` (`1× NAT Gateway`) cost reconciliation across all docs. |
| **STRIDE-per-Element** | 2026-12-27 | Enforced strict STRIDE-per-Element compliance in `threat-model/telehealth_threat_model.json` (moved `TM-01`/`TM-02` → `P2`, `TM-07`/`TM-08` → `P4`, `TM-09` → `P5`, `TM-16` → `P6`; 0 S/R/E threats on flows and 100% process coverage `P1`–`P6`), updated v2.6.2 metadata (`summary.description`, real owner/contributors inserted), and synced Section 5 of `docs/architecture_document.md`. |
| **Risk Register Polish** | 2026-12-27 | Patched `risk-register/risk_register.xlsx` (preserving all 151 original live formulas + adding live parity formula in `Risk_Heatmap!G9` = 152 total) and synced `risk_register.csv`: updated 6 moved element references in Col E (`RISK-01`/`02`/`07`/`08`/`09`/`16`), fixed `RISK-15` Residual Impact (`5` → `4`, `1×4=4 Low`, eliminating `Res_I > Inh_I` scope contradiction; new Residual totals `0 Critical / 0 High / 1 Medium / 19 Low`), updated `Scoring_Rubric!A19` to `v2.6.2`, widened Col M (`64`), adjusted row heights (`60–72pt`), enabled Landscape fit-to-width print layout, and synced `docs/architecture_document.md`, `docs/decision_log.md`, and `README.md`. |

---

## 8. Viva / Presentation Talking Points

### 1. Resolving `CR-01` — Patient Privacy vs. Emergency Doctor Access
- **Core Hook:** *"We never trade HIPAA Minimum Necessary for emergency availability—we enforce fail-closed accountability."*
- **Key Proof:** Default-deny RBAC/ABAC blocks BOLA/IDOR (`TM-06`, Critical → Low). Emergency overrides require a structured reason code, a fresh **NIST AAL3** hardware FIDO2 touch, and a **synchronous fail-closed write to S3 Object Lock Compliance Mode (`DS3`)** before Cognito mints a **30-minute, single-patient, read-only JWT** (`ADR-02`, `ADR-04`). If WORM logging fails, `0` ePHI is returned (`HTTP 503`). Parallel SNS alerting notifies the Privacy Officer in **`< 60 seconds`**, and Break-Glass tokens are strictly barred from e-Prescribing (`TP-1`).

### 2. Resolving `CR-02` — High Availability vs. Low Cloud Budget (`~$250–$400/mo`)
- **Core Hook:** *"We invest availability dollars by clinical safety tier instead of paying $1,500–$2,200/month for active-active multi-region overhead."*
- **Key Proof:** Our itemized AWS Single-Region Multi-AZ serverless/PaaS stack totals **`~$316/month`** at 500 consultations/month (`ADR-05`, `1× NAT Gateway`). **Tier 1** EHR/Break-Glass/e-Rx runs at **`99.9%`** on Multi-AZ RDS PostgreSQL (`<= 60s` sync failover) with reserved Lambda concurrency; **Tier 2** Scheduling (`99.5%`) buffers bursts via SQS; **Tier 3** HD Video runs pay-per-minute on BAA-covered Amazon Chime SDK (`$0` idle cost) and degrades cleanly to **audio-only / PSTN dial-in** on poor bandwidth (`TM-18`). CloudFront + WAF + API Gateway usage plans stop both volumetric DoS and serverless "denial-of-wallet" (`TM-03`). Single-AZ failure (`RISK-15`) reduces to Residual Low (`1×4=4`), while a rare full-region outage is accepted separately under `CR-02` with optional cold cross-region snapshots (~$2/mo extra, ~$318/mo only if enabled).

### 3. Resolving `CR-03` — Easy Login for Elderly Patients vs. Strong Authentication
- **Core Hook:** *"Security fails when elderly patients write passwords on sticky notes; psychological acceptability (`SDP-05`) is a security control."*
- **Key Proof:** Persona-split adaptive authentication (`ADR-01`) gives elderly patients (`STKH-01`) **1–2 tap NIST AAL2 synced passkeys/biometrics** with zero passwords and a strictly rate-limited recovery path (`<= 5` attempts / 15 min, `HTTP 429`). Meanwhile, high-blast-radius doctors (`STKH-02`) and admins (`STKH-03`) enforce phishing-resistant **NIST AAL3 FIDO2 hardware security keys** with zero SMS/email fallback, stopping AiTM phishing (`TM-02`, Critical → Low).

### 4. Engineering Rigor & End-to-End Parity Proof
- **Clark-Wilson Integrity for e-Prescriptions:** Prescriptions transition strictly `DRAFT → SIGNED → DISPENSED` via certified Transformation Procedures (`TP-1`–`TP-3`) signed inside FIPS KMS HSM (`ECDSA P-256`) and verified by pharmacies over **mTLS** (`IVP-1`), preventing dosage tampering and duplicate fills (`TM-19`).
- **Automated Zero-Defect Verification:** Automated cross-deliverable consistency checks were executed prior to final packaging, proving **0 errors**: 100% parity across all 42 DFD/Threat Dragon v2.6.2 elements (`EXT-1`–`5`, `P1`–`6`, `DS1`–`4`, `TB-01`–`05`, `F1`–`22`), 20/20 severity parity (`4 Critical, 11 High, 5 Medium, 0 Low` inherent [sum `246`] → `0 Critical, 0 High, 1 Medium, 19 Low` residual [sum `66`, **`73.2%` score reduction**; `RISK-07` single Medium]), valid uncompressed XML across all 5 `.drawio` diagrams with 0 overlapping shapes, and 152 live Excel formulas (`=G2*H2`, `=COUNTIFS(...)`, live `G9` parity check).
