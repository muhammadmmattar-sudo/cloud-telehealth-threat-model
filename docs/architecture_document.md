# Cloud-Hosted Telehealth Platform — Security Architecture Document

**Document Status:** Final Submission | Course: CS256 (Fall 2026) | Model: OWASP Threat Dragon v2.6.2 | Date: December 27, 2026  
**Scope:** Design-Phase Security Architecture (No Application Source Code / No Live Cloud Deployment)  
**Compliance & Standards Baseline:** HIPAA Security Rule (45 CFR Part 164 Subpart C), OWASP ASVS 5.0.0 (Level 2), NIST SP 800-63-4 / 800-63B-4, Saltzer & Schroeder (1975), Clark-Wilson Integrity Model  

---

## Section 1: System Overview & Constraints

### 1.1 Clinical Scope & Platform Capabilities

The **Cloud-Hosted Telehealth Platform** enables remote clinical care delivery between patients (including elderly and low-tech demographics), licensed physicians, clinic operations teams, and external dispensing pharmacies. The architecture handles regulated electronic Protected Health Information (**ePHI**) across two client surfaces and four core clinical domains:

| Surface / Capability | Target Users | Core Functions | ePHI / Regulated Data Handled |
| :--- | :--- | :--- | :--- |
| **Patient Mobile App** (iOS / Android) | `STKH-01` (Patients) | Passwordless login, appointment booking, encrypted video consultations, EHR viewing, prescription status tracking | Demographics, appointment reasons, live A/V streams, clinical summaries, active medications |
| **Doctor Web Portal** (SPA / Browser) | `STKH-02` (Doctors / Emergency Clinicians), `STKH-03` (Privacy Officer / Clinic Admins) | Schedule management, video consults, longitudinal EHR charting, Break-Glass emergency lookups, cryptographically signed e-Prescribing, audit review | Full clinical EHR, diagnostic attachments, DEA/NPI-bound prescriptions, Break-Glass audit records |
| **Appointment & Video Consultation Engine** | `STKH-01`, `STKH-02` | Slot reservation, triage routing, ephemeral video room provisioning, DTLS-SRTP encrypted live A/V via Amazon Chime SDK | Consultation metadata, transient A/V media streams (zero unconsented recording) |
| **EHR & e-Prescription Core** | `STKH-02`, `STKH-04` (External Pharmacies) | Relational clinical record persistence, encrypted attachment storage, Clark-Wilson signed prescription issuance and pharmacy dispensing reconciliation | Longitudinal EHR, lab/imaging PDFs, digitally signed e-Prescriptions, immutable HIPAA audit logs |

### 1.2 Design-Phase Scope Constraints

1. **Pure Engineering Design Deliverables:** No application source code or live AWS infrastructure deployment is produced. All engineering proof resides in this Architecture Document, the Decision Log (`ADR-01`–`ADR-05`), five native uncompressed `.drawio` diagrams, an OWASP Threat Dragon v2.6.2 `.json` model, and a formula-driven Excel Risk Register (`.xlsx`).
2. **Deterministic End-to-End Traceability:** Every stakeholder (`STKH-01`–`STKH-04`), misuse case (`MUC-01`–`MUC-10`), security requirement (`REQ-01`–`REQ-16`), trust boundary (`TB-01`–`TB-05`), STRIDE threat (`TM-01`–`TM-20`), risk entry (`RISK-01`–`RISK-20`), secure design principle (`SDP-01`–`SDP-07`), and decision record (`ADR-01`–`ADR-05`) is deterministically cross-referenced with 100% parity across all artifacts.
3. **Cloud-Agnostic Conceptual Design / AWS Reference Realization:** Logical security controls (edge WAF, API mediation, serverless compute, Multi-AZ relational storage, WORM object storage, KMS envelope encryption, federated IdP, BAA-covered WebRTC media) are architecturally cloud-agnostic and concretely realized on HIPAA-eligible AWS services.

### 1.3 Core Conflicting Requirements & Explicit Resolutions (`CR-01`–`CR-03`)

| Conflict ID | Conflicting Forces | Architectural Resolution | Quantitative / Verifiable Guardrails | Primary Requirements |
| :--- | :--- | :--- | :--- | :--- |
| **CR-01** | **Patient Privacy vs. Emergency Doctor Access** — Strict least-privilege access control (HIPAA Minimum Necessary) vs. life-saving, time-critical access to an unconscious or unscheduled patient's EHR. | **Controlled Break-Glass Workflow:** Default-deny RBAC/ABAC restricts clinicians to actively scheduled/assigned patients. Emergency overrides require a structured emergency reason code, an **AAL3 hardware MFA step-up**, a **fail-closed synchronous write to S3 Object Lock (WORM)** prior to releasing any ePHI, an automated **< 60s Privacy Officer alert**, and issuance of a **30-minute single-patient read-only scoped JWT**. | Break-Glass JWT TTL `<= 30 min`; single `patient_id` read-only claim scope; `0` records returned if WORM audit write fails (fail-closed); Privacy Officer alert latency `< 60 seconds`. | `REQ-04`, `REQ-05`, `REQ-06`, `REQ-11` |
| **CR-02** | **High Availability vs. Low Cloud Budget** — Clinical continuity for appointments, EHR, and emergency lookups without multi-region active-active cloud overhead. | **Single-Region Multi-AZ Serverless/PaaS + 3-Tier Graceful Degradation:** Pay-per-use serverless compute (Lambda/Fargate) and Multi-AZ RDS PostgreSQL provide automated AZ failover inside a single AWS region, paired with a deterministic **3-tier degradation model**: **Tier 1** EHR / Break-Glass & e-Prescription Core (`99.9%`), **Tier 2** Appointment Scheduling & Notifications (`99.5%`), and **Tier 3** Live Video Consultations (degrades gracefully to audio-only / PSTN dial-in fallback). | Estimated monthly spend **~$250–$400/month** (`~$316/mo` baseline at **500 consultations/month**); Multi-AZ failover RTO `<= 15 min`, RPO `<= 5 min`; edge WAF + API throttling protects both availability and cloud spend. | `REQ-13`, `REQ-14` |
| **CR-03** | **Easy Login for Elderly Patients vs. Strong Authentication** — Eliminating complex password rules, password fatigue, and lockout frustration for elderly/low-tech patients without weakening ePHI confidentiality. | **Persona-Split Adaptive Authentication:** Patients (`STKH-01`) authenticate via **NIST AAL2 synced passkeys/device biometrics** (Face ID / Touch ID / Android Biometrics) with a strictly rate-limited recovery/fallback flow (verified email/SMS OTP + step-up knowledge check + progressive backoff). Clinicians (`STKH-02`) and Admins (`STKH-03`) must authenticate with phishing-resistant **NIST AAL3 hardware MFA** (FIDO2/WebAuthn hardware security keys). | `0` password entry required for routine patient logins; patient fallback rate-limited (`<= 5` attempts / 15 min); `100%` of clinician/admin sessions enforced at NIST AAL3. | `REQ-01`, `REQ-02`, `REQ-03`, `REQ-13` |

### 1.4 Cloud Reference Stack (AWS Realization under HIPAA BAA)

All AWS services handling, transmitting, or storing ePHI operate exclusively within an executed **AWS Business Associate Addendum (BAA)** scope and inside private VPC subnets where applicable:

| Layer | Cloud-Agnostic Component | AWS Reference Service | HIPAA BAA Eligible | Primary Security Responsibility |
| :--- | :--- | :--- | :---: | :--- |
| **Edge & DDoS Protection** | CDN & Web Application Firewall | Amazon CloudFront + AWS WAF | Yes | TLS 1.3 edge termination, OWASP managed rules, IP/rate-based DDoS & bot throttling |
| **API Mediation Layer** | Managed API Gateway | Amazon API Gateway (REST/HTTP) | Yes | Complete mediation, JWT signature/claim verification, JSON Schema validation, per-route throttling |
| **Stateless Compute** | Serverless / Container Microservices | AWS Lambda & Amazon ECS Fargate (Multi-AZ) | Yes | Isolated execution of Auth/Session, Appointment/Video, EHR, Break-Glass, e-Prescription, and Audit services |
| **Transactional EHR Store** | Managed Relational Database | Amazon RDS for PostgreSQL (Multi-AZ) | Yes | ACID ePHI storage, row-level access controls, KMS AES-256 encryption at rest, automated Multi-AZ failover |
| **Immutable Audit & Blobs** | WORM Object Storage | Amazon S3 + S3 Object Lock (Compliance Mode) | Yes | 6-year tamper-proof HIPAA audit trail archival and encrypted clinical attachment storage |
| **Key Management & Secrets** | Cloud HSM / KMS & Vault | AWS KMS (CMKs) + AWS Secrets Manager | Yes | Envelope encryption (AES-256-GCM), ECDSA P-256 e-Prescription signing, automated 30-day secret rotation |
| **Identity & Access** | Managed Identity Provider | Amazon Cognito (with custom AAL2/AAL3 policies) | Yes | Patient synced passkeys (WebAuthn/AAL2), clinician/admin FIDO2 hardware MFA (AAL3), scoped JWT minting |
| **Real-Time Clinical Video** | Managed WebRTC Media Plane | Amazon Chime SDK | Yes | Ephemeral consultation rooms, DTLS-SRTP encrypted A/V streams, zero server-side unconsented recording |

---

## Section 2: Stakeholders, Security Requirements & Misuse Cases

### 2.1 Stakeholder Groups (`STKH-01`–`STKH-04`)

| Stakeholder ID | Stakeholder Group | Primary Interface(s) | Core Security & Usability Expectations | Conflict Exposure |
| :--- | :--- | :--- | :--- | :--- |
| **STKH-01** | **Patients (Including Elderly & Low-Tech Users)** | Patient Mobile App (iOS / Android) | Frictionless biometric/passkey login without password fatigue; strict confidentiality of personal EHR and private video sessions; zero sensitive medical details exposed on lock-screen notifications; reliable access to scheduled appointments and prescriptions. | `CR-01`, `CR-02`, `CR-03` |
| **STKH-02** | **Doctors & Emergency Clinicians** | Doctor Web Portal (Browser SPA) | Fast, reliable access to assigned patient charts and live video consultations; rapid, auditable emergency Break-Glass access when treating unscheduled critical patients; non-repudiable, tamper-proof e-Prescription signing; protection against account takeover. | `CR-01`, `CR-02`, `CR-03` |
| **STKH-03** | **Clinic / IT Administrators & Privacy Officer** | Doctor Web Portal (Admin/Compliance View) & AWS Control Plane | Clear separation between IT operations and ePHI content access; real-time (< 60s) visibility into Break-Glass overrides and anomalous data access; predictable cloud expenditure ($250–$400/month); tamper-evident 6-year HIPAA compliance logs. | `CR-01`, `CR-02`, `CR-03` |
| **STKH-04** | **External Pharmacies & Healthcare Regulators** | Pharmacy FHIR/REST Integration API & Compliance Audit Exports | Cryptographic assurance that received e-Prescriptions originate from a licensed clinician and have not been altered or replayed; verifiable 6-year WORM audit records and executed BAA evidence during HIPAA HHS/OCR inspections. | `CR-01` |

---

### 2.2 Security Requirements (`REQ-01`–`REQ-16`)

Every requirement below is specific, architectural, and verifiable via design review, automated policy validation, or penetration/acceptance testing.

| Req ID | Requirement Title | Specific, Testable Requirement Statement | Mapped Stakeholders | Standards Citation | Verification / Acceptance Criterion |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-01** | **Patient Adaptive Authentication (AAL2 Synced Passkeys & Fallback)** | The Patient Mobile App and Identity Provider shall authenticate patients using FIDO2/WebAuthn synced passkeys bound to platform biometrics (**NIST AAL2**), requiring zero passwords for routine login. A fallback recovery flow (verified email/SMS OTP + secondary identity factor) shall enforce progressive backoff and strict throttling (`<= 5` attempts per 15 minutes per account/IP). | `STKH-01` | **NIST SP 800-63B-4** §4.2, §5.1.1; **OWASP ASVS 5.0.0** V6.2, V6.3; **HIPAA** 45 CFR §164.312(d) | Passkey login completes in `<= 2` taps with `0` passwords; fallback endpoint returns `HTTP 429` on the 6th failed attempt within 15 minutes. |
| **REQ-02** | **Clinician & Admin Phishing-Resistant Hardware MFA (AAL3)** | All Doctor Web Portal accounts (`STKH-02`) and administrative/Privacy Officer accounts (`STKH-03`) shall enforce phishing-resistant **NIST AAL3** authentication using hardware-backed FIDO2/WebAuthn authenticators (cryptographic key non-exportable) with authenticator attestation verification. | `STKH-02`, `STKH-03` | **NIST SP 800-63B-4** §4.3, §5.1.9; **OWASP ASVS 5.0.0** V6.5; **HIPAA** 45 CFR §164.312(d) | Login attempts using password-only or SMS/TOTP-only authenticators for clinician/admin roles are rejected with `HTTP 403`. |
| **REQ-03** | **Short-Lived Scoped JWT Sessions & Immediate Revocation** | Access tokens (JWTs signed with RS256/ES256 via KMS/Cognito) shall enforce maximum lifetimes of `15 minutes` for standard sessions, include explicit `sub`, `role`, `aal`, and `aud` claims, and support immediate server-side revocation on logout, inactivity timeout (`15 min` clinician / `30 min` patient), or security alert. | `STKH-01`, `STKH-02`, `STKH-03` | **OWASP ASVS 5.0.0** V7.2, V7.4; **HIPAA** 45 CFR §164.312(a)(2)(iii) | Expired, tampered, or revoked JWTs are rejected at API Gateway with `HTTP 401` within `<= 5 seconds` of revocation event. |
| **REQ-04** | **RBAC/ABAC Least-Privilege EHR Access & BOLA Prevention** | Every EHR read/write API request shall enforce server-side RBAC + ABAC authorization verifying that the caller either owns the record (`patient_id == token.sub`) or is an assigned treating clinician with an active care relationship (`appointment_id` / care-team link), defaulting to deny on missing or ambiguous claims. | `STKH-01`, `STKH-02`, `STKH-03` | **OWASP ASVS 5.0.0** V8.2, V8.3; **HIPAA** 45 CFR §164.312(a)(1), §164.502(b) | Cross-patient IDOR/BOLA API calls (substituting another `patient_id`) return `HTTP 403` and emit an unauthorized access audit event. |
| **REQ-05** | **Controlled Break-Glass Emergency Access Workflow** | Emergency EHR access outside an assigned care relationship shall require: (1) a mandatory structured clinical reason code (`ER-LIFE-THREAT`, `ER-UNCONSCIOUS`, `ER-ALLERGY-CHECK`, `ER-CRITICAL-MED-RECON`), (2) fresh **NIST AAL3** hardware MFA step-up verification, (3) a **fail-closed synchronous write** of the override record to S3 Object Lock (WORM), and (4) minting of a single-patient **read-only** scoped JWT valid for a hard maximum of `30 minutes` (`scope=break-glass:read:patient:{id}`). | `STKH-02`, `STKH-03` | **HIPAA** 45 CFR §164.312(a)(2)(ii); **NIST SP 800-63B-4** §4.3; **OWASP ASVS 5.0.0** V8.2 | Simulated S3 WORM write failure blocks JWT issuance (`HTTP 503`, `0` ePHI returned); valid Break-Glass JWT is rejected for writes or any second `patient_id` (`HTTP 403`) and expires at `t = 30 min`. |
| **REQ-06** | **Real-Time Privacy Officer Break-Glass & Anomaly Alerting** | Every Break-Glass invocation, repeated `HTTP 403` EHR authorization failure (`>= 5` in 5 minutes), or bulk record export attempt shall trigger an automated, high-priority notification to the Privacy Officer (`STKH-03`) containing actor ID, target patient ID, reason code, and timestamp within `< 60 seconds`. | `STKH-03`, `STKH-04` | **HIPAA** 45 CFR §164.308(a)(1)(ii)(D), §164.308(a)(6); **OWASP ASVS 5.0.0** V16.4 | Synthetic Break-Glass event delivers a structured alert payload to the Privacy Officer channel in `< 60 seconds` in 100% of test executions. |
| **REQ-07** | **Encryption of ePHI in Transit (TLS 1.3 & Mutual TLS)** | All external client-to-cloud connections (Patient Mobile App, Doctor Web Portal) shall enforce **TLS 1.3** with HSTS and modern AEAD cipher suites; TLS 1.0/1.1/1.2 fallback is disabled on API endpoints. External Pharmacy API exchanges (`STKH-04`) and internal service-to-data-store links shall enforce **mTLS / TLS 1.3**. | `STKH-01`, `STKH-02`, `STKH-04` | **HIPAA** 45 CFR §164.312(e)(1), §164.312(e)(2)(ii); **OWASP ASVS 5.0.0** V12.1, V12.2 | TLS scanner confirms TLS 1.3 only on public endpoints and mTLS client-certificate rejection (`TLS handshake failure`) for unauthenticated pharmacy clients. |
| **REQ-08** | **Encrypted Real-Time Video Media & Ephemeral Room Tokens** | Live video consultations shall run on **Amazon Chime SDK** under an AWS BAA with DTLS-SRTP (AES-256) encrypted media streams. Attendee join tokens shall be single-session, bound to the specific `appointment_id` and authenticated participant identity, expire immediately upon consultation termination, and disable server-side recording by default. | `STKH-01`, `STKH-02` | **HIPAA** 45 CFR §164.312(e)(1), §164.308(b)(1); **OWASP ASVS 5.0.0** V12.1, V7.2 | Attempt to join a consultation room with an expired token or a third-party user's JWT fails with `HTTP 403`; media capture inspection confirms encrypted SRTP streams and zero stored recordings. |
| **REQ-09** | **Encryption of ePHI at Rest with Customer-Managed Keys** | All persistent ePHI (RDS PostgreSQL tables, snapshots, S3 clinical attachments, and S3 audit archives) shall be encrypted at rest using **AES-256-GCM** envelope encryption backed by AWS KMS Customer-Managed Keys (CMKs) with automatic annual key rotation enabled. | `STKH-01`, `STKH-02`, `STKH-03` | **HIPAA** 45 CFR §164.312(a)(2)(iv); **OWASP ASVS 5.0.0** V11.2, V11.3 | Infrastructure policy audit confirms 100% of RDS instances, snapshots, and S3 buckets reference KMS CMKs with `KeyRotationEnabled = true`. |
| **REQ-10** | **Clark-Wilson Cryptographic e-Prescription Integrity & Non-Repudiation** | Every e-Prescription (Constrained Data Item) shall be created exclusively via a validated Transformation Procedure that binds `prescription_id`, monotonic nonce, clinician NPI/DEA ID, patient ID, drug/dosage payload, and UTC timestamp, then signs the canonical digest using an **AWS KMS ECDSA P-256** signing key. External Pharmacies (`STKH-04`) shall verify the digital signature and transition state strictly once (`DRAFT -> SIGNED -> DISPENSED`) to prevent tampering or replay. | `STKH-02`, `STKH-04` | **HIPAA** 45 CFR §164.312(c)(1), §164.312(c)(2); **OWASP ASVS 5.0.0** V11.4; **Clark-Wilson Integrity Model** | Modifying a single byte of dosage/quantity fails ECDSA signature verification; re-submitting a `DISPENSED` prescription UUID is rejected with `HTTP 409 Conflict`. |
| **REQ-11** | **Immutable 6-Year HIPAA Audit Logging (S3 Object Lock WORM)** | All security-relevant events (authentication, EHR CRUD, Break-Glass overrides, e-Prescription signing/dispensing, admin actions) shall be written as structured, hash-chained JSON records to an **Amazon S3 bucket with Object Lock in Compliance Mode** enforcing a non-deletable **6-year retention period**. Operational/application logs shall strip all ePHI payloads. | `STKH-03`, `STKH-04` | **HIPAA** 45 CFR §164.312(b), §164.316(b)(2)(i); **OWASP ASVS 5.0.0** V16.2, V16.3 | Root/Admin `DeleteObject` or retention-shortening API call against the WORM audit bucket fails with `AccessDenied`; regex scan of CloudWatch operational logs detects `0` ePHI fields. |
| **REQ-12** | **Strict API Schema Validation, Input Sanitization & Safe Attachment Handling** | API Gateway and clinical microservices shall enforce strict OpenAPI/JSON Schema allowlist validation (rejecting unknown fields), use parameterized SQL queries exclusively (zero dynamic SQL), apply strict Content-Security-Policy (CSP) and context-aware encoding in the Doctor Web Portal, and scan uploaded EHR attachments for MIME/magic-byte validity and malware before persistence. | `STKH-01`, `STKH-02`, `STKH-04` | **OWASP ASVS 5.0.0** V1.2, V2.2, V4.1; **HIPAA** 45 CFR §164.312(c)(1) | OWASP injection/XSS payloads, mass-assignment JSON keys, and spoofed executable uploads are rejected with `HTTP 400`/`HTTP 415`. |
| **REQ-13** | **Edge DDoS Protection, WAF & Persona-Aware Rate Limiting** | Amazon CloudFront + AWS WAF (OWASP Core Rule Set + Known Bad Inputs + IP reputation) and API Gateway usage plans shall enforce layered request throttling (per-IP, per-user, and per-route burst/steady-state limits) to prevent volumetric DDoS, credential stuffing, and serverless cost-exhaustion attacks. | `STKH-01`, `STKH-02`, `STKH-03` | **OWASP ASVS 5.0.0** V4.2, V6.3; **HIPAA** 45 CFR §164.308(a)(7) | Synthetic request flood exceeding configured burst threshold is blocked at WAF/API Gateway (`HTTP 429`/`403`) without exhausting backend Lambda concurrency or budget alerts. |
| **REQ-14** | **Single-Region Multi-AZ HA & 3-Tier Graceful Degradation** | Core services shall deploy across `>= 2` Availability Zones within a single AWS region (Multi-AZ RDS PostgreSQL with synchronous standby, Multi-AZ serverless compute) within a **~$250–$400/month** baseline (500 consults/month). Failure playbooks shall enforce **3-tier graceful degradation**: Tier 1 EHR/Break-Glass & e-Rx (`99.9%`), Tier 2 Appointment Scheduling (`99.5%`), and Tier 3 Video degrading to audio-only/PSTN fallback, achieving RTO `<= 15 min` and RPO `<= 5 min`. | `STKH-01`, `STKH-02`, `STKH-03` | **HIPAA** 45 CFR §164.308(a)(7)(ii); **OWASP ASVS 5.0.0** V15.1 | Simulated primary AZ outage triggers automatic RDS failover (`<= 60s`) and preserves Tier 1 EHR/e-Rx continuity while degrading Tier 3 video cleanly to audio/PSTN within monthly cost thresholds. |
| **REQ-15** | **Automated Secrets Management, Least-Privilege IAM & Segregation of Duties** | Zero credentials or API keys shall exist in code or environment plaintext; all database and partner secrets shall reside in **AWS Secrets Manager** with automated `30-day` rotation. Microservice IAM roles shall follow strict single-purpose least privilege, and KMS key policies shall enforce **Segregation of Duties** barring IT Administrators (`STKH-03`) from invoking `kms:Decrypt` on production ePHI keys. | `STKH-03` | **OWASP ASVS 5.0.0** V13.2, V13.3; **HIPAA** 45 CFR §164.308(a)(3), §164.308(a)(4) | IAM Access Analyzer & KMS policy simulation confirm IT Admin role receives `ExplicitDeny` on `kms:Decrypt` for the EHR CMK and `0` static credentials exist. |
| **REQ-16** | **ePHI Privacy Minimization, Notification Sanitization & BAA Governance** | Outbound SMS, email, and mobile push notifications shall carry **zero ePHI** (generic prompts only, e.g., *"You have a new secure message"*). The Patient Mobile App shall disable OS screenshot capture and plaintext local caching on ePHI screens. All cloud services touching ePHI shall be restricted to AWS HIPAA-eligible services covered under an executed BAA. | `STKH-01`, `STKH-03`, `STKH-04` | **HIPAA** 45 CFR §164.502(b), §164.308(b)(1); **OWASP ASVS 5.0.0** V14.2, V16.2 | Inspection of outbound notification templates and mobile sandbox storage confirms `0` patient names, diagnoses, or medication names outside encrypted API sessions. |

---

### 2.3 Misuse Cases (`MUC-01`–`MUC-10`)

The ten misuse cases below model adversarial abuse across all four stakeholder groups (`STKH-01`–`STKH-04`), mapping threat actors to threatened legitimate use cases (`UC-01`–`UC-08`) and mitigating security requirements (`REQ-01`–`REQ-16`). See the visual UML Misuse Case diagram in [uml_misuse_cases.drawio](../diagrams/uml_misuse_cases.drawio). For visual readability, the UML diagram draws each misuse case's primary «threatens» link, while the catalog table below lists all affected use cases (additionally: MUC-02 -> UC-05; MUC-09 -> UC-03, UC-04; MUC-10 -> UC-02, UC-08).

#### Legitimate Use Case Reference Index

| Use Case ID | Legitimate Use Case | Primary Actor(s) |
| :--- | :--- | :--- |
| **UC-01** | Patient Authentication & Account Recovery | `STKH-01` |
| **UC-02** | Book Appointment & Attend Video Consultation | `STKH-01`, `STKH-02` |
| **UC-03** | View & Update Patient EHR | `STKH-01`, `STKH-02` |
| **UC-04** | Emergency Break-Glass EHR Access | `STKH-02` |
| **UC-05** | Issue & Sign e-Prescription | `STKH-02` |
| **UC-06** | Retrieve & Dispense e-Prescription | `STKH-04` |
| **UC-07** | Manage Platform Infrastructure & Configuration | `STKH-03` |
| **UC-08** | Review Audit Trails & Compliance Reports | `STKH-03`, `STKH-04` |

#### Threat Actor Index

| Threat Actor ID | Threat Actor Profile | Motivation / Capability |
| :--- | :--- | :--- |
| **TA-01** | **External Attacker / Botnet Operator** | Credential stuffing, phishing, web/API exploitation, ePHI ransomware/extortion, volumetric DDoS / cloud cost exhaustion |
| **TA-02** | **Malicious or Compromised Clinician** | Unauthorized curiosity/snooping on VIP or family records, Break-Glass abuse, unauthorized EHR exfiltration |
| **TA-03** | **Rogue IT / Cloud Administrator** | Abusing privileged cloud/database access to harvest ePHI or erase incriminating audit records |
| **TA-04** | **Fraudulent Actor / Rogue Pharmacy Endpoint** | Forging controlled-substance e-Prescriptions, altering dosages in transit, replaying valid prescriptions for multiple fills |

#### Misuse Case Catalog (`MUC-01`–`MUC-10`)

| Misuse Case ID | Misuse Case Name | Threat Actor | Targeted Stakeholder(s) | Threatened Use Case(s) | Attack Scenario Summary | Mitigating Requirements |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **MUC-01** | **Credential Stuffing & Phishing of Elderly Patient Login** | `TA-01` | `STKH-01` | `UC-01` | Attacker launches automated credential stuffing or social-engineering phishing against elderly patients' mobile login or fallback recovery endpoints to hijack accounts and harvest ePHI. | `REQ-01`, `REQ-03`, `REQ-13` |
| **MUC-02** | **Clinician Portal Account Takeover via Phishing or Session Hijack** | `TA-01` | `STKH-02` | `UC-03`, `UC-05` | Attacker uses an Adversary-in-the-Middle (AiTM) phishing proxy or stolen session token to impersonate a licensed physician on the Doctor Web Portal, gaining multi-patient EHR and prescribing access. | `REQ-02`, `REQ-03`, `REQ-07` |
| **MUC-03** | **Unauthorized Cross-Patient EHR Snooping (IDOR / BOLA)** | `TA-02` | `STKH-01`, `STKH-02` | `UC-03` | Authenticated clinician or compromised patient manipulates object identifiers (`patient_id` / `record_id`) in API calls to read or alter records belonging to patients outside their active care relationship. | `REQ-04`, `REQ-11`, `REQ-12` |
| **MUC-04** | **Abuse of Emergency Break-Glass for Non-Emergency Lookup** | `TA-02` | `STKH-01`, `STKH-02`, `STKH-03` | `UC-04` | Insider clinician invokes the emergency Break-Glass override without a legitimate medical emergency to inspect a celebrity, colleague, or family member's medical history while attempting to evade detection. | `REQ-05`, `REQ-06`, `REQ-11` |
| **MUC-05** | **Video Consultation Eavesdropping or Unauthorized Room Hijacking** | `TA-01` | `STKH-01`, `STKH-02` | `UC-02` | Attacker intercepts consultation media traffic or replays/guesses a Chime meeting link/token to silently join an active clinical video session and record sensitive patient disclosures. | `REQ-07`, `REQ-08`, `REQ-03` |
| **MUC-06** | **e-Prescription Forgery, Dosage Tampering, or Replay Dispensing** | `TA-04` | `STKH-02`, `STKH-04` | `UC-05`, `UC-06` | Attacker intercepts and alters dosage/quantity fields on an e-Prescription payload, forges a prescription claiming clinician identity, or replays a previously dispensed prescription across pharmacies. | `REQ-10`, `REQ-07`, `REQ-12` |
| **MUC-07** | **SQL Injection & Malicious EHR Attachment Upload (Stored XSS / Malware)** | `TA-01` | `STKH-01`, `STKH-02` | `UC-03` | Attacker injects SQL payloads into search/triage parameters or uploads a polyglot/malicious file disguised as a lab PDF to execute Stored XSS in the Doctor Web Portal or extract RDS ePHI. | `REQ-12`, `REQ-09`, `REQ-13` |
| **MUC-08** | **Privileged IT Admin ePHI Exfiltration & Audit Log Tampering** | `TA-03` | `STKH-03`, `STKH-04` | `UC-07`, `UC-08` | Rogue cloud/IT administrator snapshots the EHR database or reads S3 clinical objects directly, then attempts to delete or modify HIPAA audit logs to conceal the breach prior to regulatory review. | `REQ-09`, `REQ-11`, `REQ-15`, `REQ-06` |
| **MUC-09** | **Volumetric / Application-Layer DoS & Cloud Budget Exhaustion** | `TA-01` | `STKH-01`, `STKH-02`, `STKH-03` | `UC-02`, `UC-03`, `UC-04` | Botnet floods public API endpoints and video room provisioning routes to deny clinical care during active consultations and trigger runaway serverless/Chime SDK billing (denial-of-wallet) beyond the $250–$400/month cap. | `REQ-13`, `REQ-14` |
| **MUC-10** | **ePHI Leakage via Push/SMS Notifications, Client Caches, or Non-BAA Logs** | `TA-01` | `STKH-01`, `STKH-04` | `UC-01`, `UC-02`, `UC-08` | Passive observer, device thief, or third-party push/SMS relay extracts diagnoses, appointment specialties, or medication names leaked through unencrypted push notifications, mobile screen caches, or verbose operational logs. | `REQ-16`, `REQ-09`, `REQ-11` |

---

### 2.4 Phase 1 Traceability Matrix (`STKH` ↔ `MUC` ↔ `REQ`)

| Misuse Case | Targeted Stakeholders | Mitigating Requirements | Conflict Link |
| :--- | :--- | :--- | :--- |
| `MUC-01` | `STKH-01` | `REQ-01`, `REQ-03`, `REQ-13` | `CR-03` |
| `MUC-02` | `STKH-02` | `REQ-02`, `REQ-03`, `REQ-07` | `CR-03` |
| `MUC-03` | `STKH-01`, `STKH-02` | `REQ-04`, `REQ-11`, `REQ-12` | `CR-01` |
| `MUC-04` | `STKH-01`, `STKH-02`, `STKH-03` | `REQ-05`, `REQ-06`, `REQ-11` | `CR-01` |
| `MUC-05` | `STKH-01`, `STKH-02` | `REQ-07`, `REQ-08`, `REQ-03` | `CR-01` |
| `MUC-06` | `STKH-02`, `STKH-04` | `REQ-10`, `REQ-07`, `REQ-12` | — |
| `MUC-07` | `STKH-01`, `STKH-02` | `REQ-12`, `REQ-09`, `REQ-13` | — |
| `MUC-08` | `STKH-03`, `STKH-04` | `REQ-09`, `REQ-11`, `REQ-15`, `REQ-06` | `CR-01` |
| `MUC-09` | `STKH-01`, `STKH-02`, `STKH-03` | `REQ-13`, `REQ-14` | `CR-02` |
| `MUC-10` | `STKH-01`, `STKH-04` | `REQ-16`, `REQ-09`, `REQ-11` | `CR-01` |

*Coverage Check: 4/4 Stakeholders (`STKH-01`–`STKH-04`), 16/16 Security Requirements (`REQ-01`–`REQ-16`), and 10/10 Misuse Cases (`MUC-01`–`MUC-10`) are fully mapped with zero orphan IDs.*


---

## Section 3: System Architecture & Trust Boundaries

### 3.1 Logical Component & DFD Level 1 Inventory

The platform follows a layered, zero-trust microservice architecture modeled in [dfd_level1.drawio](../diagrams/dfd_level1.drawio) and physically realized in [aws_deployment.drawio](../diagrams/aws_deployment.drawio). Every element below maintains 100% deterministic parity with the OWASP Threat Dragon v2.6.2 threat model.

#### External Entities (`EXT-1`–`EXT-5`)

| Entity ID | External Entity | Mapped Stakeholder | Trust Level | Interface & Protocol |
| :--- | :--- | :---: | :--- | :--- |
| **EXT-1** | **Patient (Mobile App — iOS/Android)** | `STKH-01` | Untrusted (Public Internet) | HTTPS / TLS 1.3 (API); DTLS-SRTP (Chime Video) |
| **EXT-2** | **Doctor / Emergency Clinician (Web Portal SPA)** | `STKH-02` | Untrusted (Public Internet) | HTTPS / TLS 1.3 (API); DTLS-SRTP (Chime Video) |
| **EXT-3** | **Privacy Officer / Clinic IT Admin** | `STKH-03` | Untrusted (Public Internet; AAL3 Admin) | HTTPS / TLS 1.3 + AAL3 (Audit/Ops); High-Priority Alert Sink |
| **EXT-4** | **Amazon Chime SDK (BAA Media Plane)** | `STKH-01`, `STKH-02` | Semi-Trusted External (AWS BAA) | TLS 1.3 Control Plane; DTLS-SRTP AES-256 Media / PSTN Fallback |
| **EXT-5** | **External Pharmacy API (FHIR/REST)** | `STKH-04` | Semi-Trusted External Partner | Mutual TLS (mTLS) / TLS 1.3 + ECDSA P-256 Signature Verification |

#### Application & Edge Processes (`P1`–`P6`)

| Process ID | Component Name | Tier / Subnet | Core Security & Clinical Responsibilities |
| :--- | :--- | :--- | :--- |
| **P1** | **CloudFront / WAF & API Gateway** | Cloud Edge | TLS 1.3 termination, OWASP WAF rules, IP/route throttling, JWT signature & claim verification, OpenAPI/JSON Schema allowlist enforcement |
| **P2** | **Identity & Auth Service (Amazon Cognito)** | Cloud Edge (Managed IdP) | Persona-split auth (AAL2 patient synced passkeys + rate-limited fallback; AAL3 clinician/admin FIDO2 hardware MFA), Break-Glass step-up verification, scoped JWT minting |
| **P3** | **Appointment & Notification Service** | Private App Tier (Multi-AZ) | Appointment booking/triage, care-team assignment writes, zero-ePHI push/SMS reminders (`REQ-16`) |
| **P4** | **EHR & Break-Glass Override Service** | Private App Tier (Multi-AZ) | RBAC/ABAC EHR CRUD (`REQ-04`), Break-Glass emergency orchestration (`REQ-05`), fail-closed synchronous WORM audit write (`REQ-11`), `<60s` Privacy Officer alerting (`REQ-06`), malware/MIME attachment validation |
| **P5** | **e-Prescription Service (Clark-Wilson TP)** | Private App Tier (Multi-AZ) | Constrained Data Item (CDI) prescription assembly, KMS ECDSA P-256 signing, monotonic nonce & anti-replay state machine (`DRAFT -> SIGNED -> DISPENSED`), mTLS pharmacy dispatch (`REQ-10`) |
| **P6** | **Video Session Broker Service** | Private App Tier (Multi-AZ) | Appointment-bound ephemeral Chime meeting creation, single-session attendee join tokens, immediate post-visit token teardown, Tier-3 audio/PSTN failover coordination (`REQ-08`, `REQ-14`) |

#### Isolated Data Stores (`DS1`–`DS4`)

| Store ID | Data Store | Tier / Subnet | Protection Controls |
| :--- | :--- | :--- | :--- |
| **DS1** | **RDS PostgreSQL (Multi-AZ)** | Isolated Data Tier | Synchronous Multi-AZ standby (`<= 60s` failover), KMS CMK AES-256 at rest, TLS 1.3 in transit, parameterized SQL only, zero public IP |
| **DS2** | **S3 ePHI Attachments Bucket** | Isolated Data Tier (VPC Gateway Endpoint) | Server-side KMS CMK AES-256-GCM encryption, Block Public Access enforced, bucket policy restricted to `P4` IAM role + VPC endpoint, pre-write malware scan |
| **DS3** | **S3 Object Lock Audit Vault (WORM)** | Isolated Data Tier (VPC Gateway Endpoint) | S3 Object Lock **Compliance Mode** (6-year non-deletable HIPAA retention), hash-chained structured JSON events, fail-closed synchronous write target |
| **DS4** | **AWS KMS & Secrets Manager** | Isolated Data Tier (VPC Interface Endpoint) | Dedicated CMKs (EHR DB, S3 ePHI, ECDSA P-256 e-Rx signing) with annual rotation; Secrets Manager 30-day DB & mTLS cert rotation; KMS policy bars IT Admins from `kms:Decrypt` (`REQ-15`) |

---

### 3.2 Explicit Trust Boundaries (`TB-01`–`TB-05`)

Every crossing of a trust boundary enforces explicit authentication, encryption, schema validation, and least-privilege mediation:

| Boundary ID | Trust Boundary Name | Crossing Elements | Security Controls Enforced at Boundary | Mapped Requirements |
| :--- | :--- | :--- | :--- | :--- |
| **TB-01** | **Untrusted Internet ↔ Cloud Edge** | `EXT-1`, `EXT-2`, `EXT-3` ↔ `P1` (CloudFront, WAF, API Gateway) & `P2` (Cognito) | TLS 1.3 only + HSTS; AWS WAF OWASP CRS + IP/rate limiting; NIST AAL2 (patients) / AAL3 (clinicians/admins) auth; JWT verification; OpenAPI allowlist schema validation; zero-ePHI outbound alerts (`F1`–`F3`, `F10`, `F11`). | `REQ-01`, `REQ-02`, `REQ-03`, `REQ-07`, `REQ-12`, `REQ-13`, `REQ-16` |
| **TB-02** | **Cloud Edge ↔ Private Application Tier** | `P1` / `P2` ↔ `P3` (Appointment), `P4` (EHR/Break-Glass), `P5` (e-Prescription), `P6` (Video Session Broker) | Private VPC integration (no public IPs on compute); verified JWT identity context (`sub`, `role`, `aal`, `scope`) propagated via signed authorizer claims; per-route IAM invoke permissions; server-side ABAC care-team verification (`F5`–`F9`). | `REQ-03`, `REQ-04`, `REQ-05`, `REQ-12`, `REQ-15` |
| **TB-03** | **Private App Tier ↔ Isolated Data Tier** | `P3`, `P4`, `P5` ↔ `DS1` (RDS Multi-AZ), `DS2` (S3 ePHI), `DS3` (S3 WORM Audit), `DS4` (KMS & Secrets Manager) | Isolated subnets with zero Internet route; Security Group allowlists per service; VPC Gateway/Interface Endpoints; TLS 1.3 DB connections; auto-rotated Secrets Manager credentials; KMS CMK policy segregation of duties; fail-closed synchronous S3 WORM writes (`F12`–`F18`). | `REQ-09`, `REQ-10`, `REQ-11`, `REQ-14`, `REQ-15` |
| **TB-04** | **Cloud Platform ↔ External Video Media Plane** | `P6`, `EXT-1`, `EXT-2` ↔ `EXT-4` (Amazon Chime SDK under AWS BAA) | Executed AWS BAA coverage; TLS 1.3 signed control-plane API (`F19`); single-session appointment-bound join tokens; DTLS-SRTP (AES-256) encrypted A/V media streams (`F20`, `F21`); recording disabled by default; Tier-3 audio/PSTN fallback. | `REQ-07`, `REQ-08`, `REQ-14`, `REQ-16` |
| **TB-05** | **Cloud Platform ↔ External Pharmacy API** | `P5` (e-Prescription Service) ↔ `EXT-5` (External Pharmacy API) | Mutual TLS (mTLS over TLS 1.3) using auto-rotated client certificates from `DS4`; Clark-Wilson ECDSA P-256 signature verification on canonical prescription payload; monotonic nonce and single-use `SIGNED -> DISPENSED` anti-replay state lock (`F22`). | `REQ-07`, `REQ-10`, `REQ-12`, `REQ-15` |

---

### 3.3 Canonical DFD Level 1 Data Flow Inventory (`F1`–`F22`)

All 22 data flows below are strictly 1-to-1 directed flows matching [dfd_level1.drawio](../diagrams/dfd_level1.drawio) and the Threat Dragon v2.6.2 model *(Note: `F4` between `P1` and `P2` is an intra-edge delegation flow inside `TB-01` rather than an external boundary crossing)*:

| Flow ID | Source | Target | Trust Boundary | Protocol & Security Controls | Payload Summary |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **F1** | `EXT-1` (Patient) | `P1` (Edge/API GW) | `TB-01` | HTTPS / TLS 1.3 + WAF + AAL2 JWT | Passkey auth, appointment booking, EHR read, video join |
| **F2** | `EXT-2` (Doctor) | `P1` (Edge/API GW) | `TB-01` | HTTPS / TLS 1.3 + WAF + AAL3 JWT | Hardware MFA auth, EHR CRUD, Break-Glass request, e-Rx submit |
| **F3** | `EXT-3` (Privacy Officer / Admin) | `P1` (Edge/API GW) | `TB-01` | HTTPS / TLS 1.3 + WAF + AAL3 JWT | Audit log queries, compliance exports, config management |
| **F4** | `P1` (Edge/API GW) | `P2` (Cognito IdP) | Edge | TLS 1.3 / OIDC / WebAuthn | AAL2/AAL3 auth challenge, Break-Glass step-up, JWT validation |
| **F5** | `P1` (Edge/API GW) | `P3` (Appointment Svc) | `TB-02` | Private VPC / TLS 1.3 + Verified Claims | Validated slot booking, triage, and reschedule requests |
| **F6** | `P1` (Edge/API GW) | `P4` (EHR/Break-Glass) | `TB-02` | Private VPC / TLS 1.3 + Verified Claims | Validated EHR CRUD, Break-Glass override, audit queries |
| **F7** | `P1` (Edge/API GW) | `P5` (e-Prescription) | `TB-02` | Private VPC / TLS 1.3 + Verified Claims | Validated clinician prescription creation & signing request |
| **F8** | `P1` (Edge/API GW) | `P6` (Video Broker) | `TB-02` | Private VPC / TLS 1.3 + Verified Claims | Authenticated consultation room & join-token request |
| **F9** | `P4` (EHR/Break-Glass) | `P2` (Cognito IdP) | `TB-02` | Internal TLS 1.3 + IAM SigV4 | Mint 30-min single-patient read-only Break-Glass JWT (post-WORM ACK) |
| **F10** | `P3` (Appointment Svc) | `EXT-1` (Patient) | `TB-01` | TLS 1.3 Push / SMS Gateway | Generic zero-ePHI appointment reminder notification |
| **F11** | `P4` (EHR/Break-Glass) | `EXT-3` (Privacy Officer) | `TB-01` | TLS 1.3 SNS / Encrypted Alert | `<60s` high-priority Break-Glass override & anomaly alert |
| **F12** | `P3` (Appointment Svc) | `DS1` (RDS Multi-AZ) | `TB-03` | Private Subnet / TLS 1.3 + Param SQL | Read/write appointment schedules & active care-team links |
| **F13** | `P4` (EHR/Break-Glass) | `DS1` (RDS Multi-AZ) | `TB-03` | Private Subnet / TLS 1.3 + Param SQL | Read/write longitudinal EHR & verify ABAC care-team link |
| **F14** | `P4` (EHR/Break-Glass) | `DS2` (S3 ePHI Bucket) | `TB-03` | S3 VPC Gateway Endpoint / TLS 1.3 | Store/retrieve malware-scanned, KMS-encrypted lab/imaging PDFs |
| **F15** | `P4` (EHR/Break-Glass) | `DS3` (S3 WORM Vault) | `TB-03` | S3 VPC Gateway Endpoint (Fail-Closed) | Synchronous write of hash-chained EHR/Break-Glass/e-Rx WORM audit log |
| **F16** | `P5` (e-Prescription) | `DS1` (RDS Multi-AZ) | `TB-03` | Private Subnet / TLS 1.3 + Param SQL | Persist prescription state (`DRAFT->SIGNED->DISPENSED`) & nonce |
| **F17** | `P5` (e-Prescription) | `DS4` (KMS & Secrets) | `TB-03` | VPC Interface Endpoint / TLS 1.3 | KMS ECDSA P-256 signing & auto-rotated Pharmacy mTLS cert fetch |
| **F18** | `P4` (EHR/Break-Glass) | `DS4` (KMS & Secrets) | `TB-03` | VPC Interface Endpoint / TLS 1.3 | KMS CMK envelope crypto & auto-rotated RDS DB credentials |
| **F19** | `P6` (Video Broker) | `EXT-4` (Chime SDK) | `TB-04` | TLS 1.3 / AWS BAA Control Plane | Create ephemeral room & request single-session join tokens |
| **F20** | `EXT-1` (Patient) | `EXT-4` (Chime SDK) | `TB-04` | DTLS-SRTP (AES-256) / PSTN Fallback | Patient live encrypted video/audio consultation stream |
| **F21** | `EXT-2` (Doctor) | `EXT-4` (Chime SDK) | `TB-04` | DTLS-SRTP (AES-256) / PSTN Fallback | Doctor live encrypted video/audio consultation stream |
| **F22** | `P5` (e-Prescription) | `EXT-5` (Pharmacy API) | `TB-05` | mTLS / TLS 1.3 + ECDSA P-256 Sig | Signed e-Prescription transmission & single-dispense ACK |

### 3.4 Single-Region Multi-AZ AWS Deployment Architecture

As depicted in [aws_deployment.drawio](../diagrams/aws_deployment.drawio), the VPC (`10.0.0.0/16`) spans two Availability Zones (`us-east-1a` and `us-east-1b`) with strict three-tier network segmentation:
- **Public / Egress Subnets (`10.0.1.0/24`, `10.0.2.0/24`):** Host **1× NAT Gateway + Internet Gateway** in AZ-1 (`10.0.1.0/24`) with an automated standby egress route failover target in AZ-2 (`10.0.2.0/24`)—avoiding a second idle NAT Gateway (~$33/month savings per `CR-02` to hold the total stack at `~$316/month`). All outbound `P5` (External Pharmacy mTLS) and `P6` (Amazon Chime SDK control plane) traffic routes strictly through this NAT Gateway; zero application workloads or databases reside in public subnets.
- **Private Application Subnets (`10.0.11.0/24`, `10.0.12.0/24`):** Host stateless Multi-AZ Lambda functions / ECS Fargate tasks for `P3`–`P6`, reachable exclusively from `P1` (API Gateway VPC Link) via strict Security Groups.
- **Isolated Data Subnets (`10.0.21.0/24`, `10.0.22.0/24`):** Have **no route to an Internet Gateway or NAT Gateway**. Host `DS1` (RDS PostgreSQL Primary in AZ-1 with synchronous standby in AZ-2) and VPC Endpoints (`S3 Gateway Endpoint` for `DS2`/`DS3`; `Interface Endpoints` for `DS4` KMS, Secrets Manager, and CloudWatch Logs).

---

## Section 4: Resolving the Three Conflicting Requirements

### 4.1 CR-01 — Patient Privacy vs. Emergency Doctor Access (Break-Glass Workflow)

**Architectural Tension:** HIPAA Minimum Necessary (45 CFR §164.502(b)) requires strict least-privilege isolation so doctors cannot browse unassigned patient charts, yet HIPAA Emergency Access (45 CFR §164.312(a)(2)(ii)) demands rapid, life-saving EHR access when an unscheduled or unconscious patient presents in crisis.

**Resolution — Controlled, Fail-Closed Break-Glass Workflow** (visualized in [break_glass_sequence.drawio](../diagrams/break_glass_sequence.drawio)):

1. **Default-Deny Baseline Enforcement:** A clinician (`STKH-02`) attempting `GET /ehr/{patient_id}` without an active care-team or scheduled appointment link in `DS1` is blocked by `P4` with `HTTP 403 Forbidden (Break-Glass Required)`.
2. **Structured Reason Code Capture:** The Doctor Web Portal presents an explicit legal-attestation modal requiring selection of an enumerated clinical reason code (`ER-LIFE-THREAT`, `ER-UNCONSCIOUS`, `ER-ALLERGY-CHECK`, or `ER-CRITICAL-MED-RECON`) plus mandatory free-text clinical justification (`>= 20` characters).
3. **NIST AAL3 Hardware MFA Step-Up:** `P4` triggers a fresh, non-cached WebAuthn hardware-key challenge via `P2` (Amazon Cognito). The clinician must physically touch their registered FIDO2 security key to prove live presence and defeat session-hijack abuse.
4. **Fail-Closed Synchronous S3 WORM Audit Write:** Before any emergency token is minted or any ePHI byte is queried, `P4` executes a **synchronous `PutObject`** write to `DS3` (S3 Object Lock in Compliance Mode, 6-year retention) containing clinician NPI/ID, target `patient_id`, reason code, justification, source IP, hardware authenticator ID, UTC timestamp, and previous record SHA-256 hash.
   - **Fail-Closed Guarantee:** If `DS3` returns an error, timeout, or lacks an Object Lock retention confirmation (`HTTP != 200`), `P4` **aborts immediately** (`HTTP 503 Service Unavailable`), mints zero tokens, and returns zero ePHI. Unaudited overrides are prevented by the fail-closed execution gate.
5. **Parallel Real-Time Privacy Officer Alert (`< 60s` SLA):** Immediately upon receiving the WORM `ETag` confirmation, `P4` publishes an encrypted high-priority event to Amazon SNS / PagerDuty-style alerting routed to the Privacy Officer (`STKH-03`), targeting delivery in `< 60 seconds` with the immutable S3 WORM object URI for mandatory 24-hour post-incident clinical verification.
6. **30-Minute Single-Patient Read-Only Scoped JWT:** In parallel with Step 5, `P4` instructs `P2` to mint a tightly constrained Break-Glass JWT containing:
   - `scope: "break-glass:read:patient:{target_patient_id}"`
   - `exp: iat + 1800` (hard non-renewable 30-minute expiration)
   - `readonly: true` (all `POST`/`PUT`/`PATCH`/`DELETE` EHR mutations and e-Prescription issuance remain blocked until a formal care-team relationship is registered)
   - `audit_etag: "{worm_object_etag}"`
7. **Mediated Read-Only Retrieval & Hard Expiry:** `P1` and `P4` validate that every subsequent request matches the exact `patient_id` claim and uses `GET` only. Any attempt to pivot to a second patient or modify data returns `HTTP 403` and triggers a secondary security alert.

---

### 4.2 CR-02 — High Availability vs. Low Cloud Budget

**Architectural Tension:** Telehealth services require dependable clinical availability (HIPAA Contingency Plan 45 CFR §164.308(a)(7)), but small/mid-sized clinics operating at ~500 consultations/month cannot sustain multi-region active-active cloud architectures costing $1,450–$2,200+/month.

#### 4.2.1 Three-Tier Graceful Degradation Model

Rather than over-provisioning expensive active-active multi-region redundancy uniformly across every feature, availability investment is tiered by **clinical safety criticality**:

| Availability Tier | Clinical Capabilities Covered | Target SLA | Architectural Redundancy | Graceful Degradation Behavior on Failure |
| :--- | :--- | :---: | :--- | :--- |
| **Tier 1 (Mission-Critical Clinical Core)** | EHR Read/Write (`P4`), Break-Glass Emergency Access (`P4` + `DS3`), e-Prescription Signing & Dispatch (`P5`) | **99.9%** (`<= 43 min/mo` max unplanned downtime) | Multi-AZ RDS PostgreSQL synchronous standby (`<= 60s` auto-failover), Multi-AZ serverless Lambda/Fargate, regionally durable S3 (11 nines) + KMS | If primary AZ fails, RDS promotes standby automatically (`RTO <= 15 min`, `RPO <= 5 min`). If write path degrades, read-only EHR & Break-Glass remain accessible from standby/cached read path. |
| **Tier 2 (Operational Scheduling & Alerts)** | Appointment Booking, Rescheduling, Triage Queues, Zero-ePHI Reminders (`P3`) | **99.5%** (`<= 3.6 hrs/mo`) | Multi-AZ serverless Lambda + SQS dead-letter retry queues | Transient write spikes queue asynchronously in SQS with idempotent replay; non-critical reminder delays do not impact Tier 1 EHR or active visits. |
| **Tier 3 (Bandwidth-Heavy Real-Time Media)** | Live HD Video Consultations (`P6` + `EXT-4` Amazon Chime SDK) | **Best-Effort Video → 99.5% Audio/PSTN** | Pay-per-minute managed Chime SDK media plane (zero idle video servers) | If patient bandwidth drops or Chime WebRTC video degrades, `P6` drops video tracks cleanly to **audio-only WebRTC** or issues a one-tap **PSTN dial-in bridge** while keeping Tier 1 EHR & e-Rx fully operational. |

#### 4.2.2 Itemized Monthly AWS Cost Estimate (~500 Consultations / Month)

**Workload Sizing Baseline:** 500 consultations/month × 20 min avg × 2 attendees = `20,000` attendee-minutes/month; ~2,000 active patients; ~25 clinicians; ~150,000 API calls/month; 50 GB RDS EHR storage; 120 GB S3 ePHI + WORM audit logs.

| AWS Service / Component | Sizing & Tier Configuration | Est. Monthly Cost (USD) | Cost Optimization Mechanism |
| :--- | :--- | :---: | :--- |
| **Amazon RDS PostgreSQL (Multi-AZ)** | `db.t4g.medium` Multi-AZ (Graviton ARM) + 50 GB gp3 + 50 GB automated backups | **$118** | Single-region Multi-AZ standby (eliminates cross-region replication & secondary DB cluster) |
| **VPC Networking (NAT GW + Endpoints)** | 1× NAT Gateway (egress to Chime/Pharmacy) + 2× Interface Endpoints (KMS, Secrets) + Free S3 Gateway Endpoint | **$62** | Free S3 Gateway Endpoint avoids NAT data-processing fees for EHR attachments & WORM logs |
| **Amazon Chime SDK (BAA Video + PSTN)** | 20,000 attendee-min @ $0.0017/min ($34) + PSTN audio fallback reserve ($6) | **$40** | Pure pay-per-minute consumption; $0 idle cost vs. dedicated media servers |
| **API Gateway + Lambda / ECS Fargate** | ~150k–300k API requests + Multi-AZ serverless compute (ARM64) | **$28** | Scale-to-zero serverless compute eliminates 24/7 idle EC2 instances |
| **AWS Backup, GuardDuty & Security Hub** | Daily encrypted RDS snapshots + HIPAA threat detection & posture checks | **$22** | Scoped strictly to single region & low telemetry volume |
| **CloudFront + AWS WAF** | 1 Web ACL + OWASP Core Managed Rules + rate-limit rules + SPA/API edge traffic | **$18** | Edge caching & WAF throttling prevent serverless "denial-of-wallet" spikes |
| **Amazon Cognito + CloudWatch / SNS** | ~2,025 MAUs (within Cognito free tier) + `<60s` Privacy Officer SNS alarms | **$14** | Leverages Cognito free tier (< 10k MAUs) with lightweight SNS alerting |
| **Amazon S3 (ePHI + WORM Audit Vault)** | 100 GB S3 Standard (ePHI) + 20 GB S3 Object Lock Compliance (Glacier Instant Retrieval for older audit years) | **$8** | Lifecycle tiering for 6-year WORM audit logs after 90 days |
| **AWS KMS + AWS Secrets Manager** | 3× CMKs ($3) + 6× auto-rotated secrets ($2.40) + API calls ($0.60) | **$6** | Minimal key count with envelope encryption data-key caching |
| **TOTAL (Single-Region Multi-AZ Target)** | **Production Telehealth Stack (~500 consults/mo)** | **$316 / month** | **Squarely within the $250–$400/month budget ceiling** |
| *Comparison: Multi-Region Active-Active* | *Aurora Global DB + Dual-Region WAF/NAT/Endpoints + Route 53 Active-Active + S3 CRR* | *$1,450 – $2,200 / month* | *Rejected (4.5×–7× budget overrun; unjustified for 500 consults/mo)* |

---

### 4.3 CR-03 — Easy Login for Elderly Patients vs. Strong Authentication

**Architectural Tension:** Elderly and low-tech patients (`STKH-01`) frequently abandon care or write passwords on paper when forced through complex 16-character passwords and 6-digit TOTP authenticator apps. Conversely, clinicians (`STKH-02`) and administrators (`STKH-03`) hold high-blast-radius access across thousands of patient charts and prescribing authority, making phishing-resistant cryptographic authentication mandatory.

**Resolution — Persona-Split Adaptive Authentication Matrix (NIST SP 800-63B-4):**

| Dimension | Persona A: Elderly / General Patients (`STKH-01`) | Persona B: Doctors & Emergency Clinicians (`STKH-02`) | Persona C: Clinic/IT Admins & Privacy Officer (`STKH-03`) |
| :--- | :--- | :--- | :--- |
| **NIST Assurance Level** | **NIST AAL2** (Phishing-resistant synced passkey) | **NIST AAL3** (Hardware-bound phishing-resistant MFA) | **NIST AAL3** (Hardware-bound phishing-resistant MFA) |
| **Primary Authenticator** | **Synced Passkey** (iCloud Keychain / Google Password Manager) unlocked via native device biometrics (Face ID, Touch ID, Android Fingerprint) | **Hardware FIDO2 / WebAuthn Security Key** (e.g., YubiKey FIPS; non-exportable resident key + PIN/touch) | **Dual Hardware FIDO2 Security Keys** (primary + vault backup key) with mandatory attestation verification |
| **UX Friction (Routine Login)** | **1–2 taps; zero passwords typed.** Large-font accessibility prompt ("Sign in with Face/Fingerprint"). | Single hardware key tap + PIN on Doctor Web Portal; re-touch required for Break-Glass step-up and controlled-substance e-Rx. | Hardware key tap + PIN; explicit role assumption with zero direct ePHI decryption (`REQ-15`). |
| **Fallback / Recovery Path** | **Rate-Limited Recovery:** Verified Email/SMS OTP + DOB/patient-ID check (`<= 5` attempts / 15 min, progressive lockout, `HTTP 429` WAF block, alert on new device registration). | **Zero SMS/Email Fallback.** Lost key requires in-person or video identity proofing by Clinic Admin (`STKH-03`) + activation of pre-enrolled backup FIDO2 key. | **Zero SMS/Email Fallback.** Dual-custody admin break-glass recovery protocol logged to S3 WORM (`DS3`). |
| **Session Lifetime & Idle Timeout** | `15 min` access JWT; `30 min` idle timeout; seamless silent biometric re-auth on mobile foreground. | `15 min` access JWT; `15 min` strict HIPAA automatic logoff; `30 min` hard non-renewable TTL for Break-Glass JWTs. | `15 min` access JWT; `10 min` strict idle timeout; no persistent refresh tokens. |
| **Risk-Adaptive Step-Up Triggers** | New device login, impossible travel IP, or downloading full EHR summary triggers fresh biometric passkey prompt + SMS/email security notice (zero ePHI). | Every Break-Glass override (`CR-01`) and high-risk e-Prescription forces live AAL3 hardware touch (`auth_time < 60s`). | Any IAM/KMS/WORM policy view or compliance audit export forces fresh AAL3 touch. |


---

## Section 5: Threat Model Summary & Attack Tree

### 5.1 Methodology & Severity Scoring Rubric

Boundary-level STRIDE threat modeling was conducted across all five explicit trust boundaries (`TB-01`–`TB-05`) in [telehealth_threat_model.json](../threat-model/telehealth_threat_model.json) (OWASP Threat Dragon v2.6.2 AntV X6 schema, strict STRIDE-per-Element compliance) with **100% element parity** against [dfd_level1.drawio](../diagrams/dfd_level1.drawio) (`EXT-1`–`EXT-5`, `P1`–`P6`, `DS1`–`DS4`, `TB-01`–`TB-05`, `F1`–`F22`).

Every threat (`TM-01`–`TM-20`) is scored using the unified clinical risk rubric shared identically across Threat Dragon, this section, and the Phase 4 Risk Register (`RISK-01`–`RISK-20`):

| Inherent Risk Score (`Likelihood × Impact`) | Severity Rating | Clinical / HIPAA Interpretation |
| :---: | :---: | :--- |
| **16 – 25** | **Critical** | Immediate patient safety threat, mass ePHI breach (`>= 500` records / HHS reportable), or full clinical service outage |
| **10 – 15** | **High** | Targeted ePHI exposure, unauthorized Break-Glass/e-Prescription abuse, or audit-integrity violation |
| **5 – 9** | **Medium** | Localized availability degradation, single-session disruption, or constrained partner impersonation |
| **1 – 4** | **Low** | Minor operational friction with zero ePHI confidentiality or clinical safety impact |

### 5.2 Trust Boundary Threat Summary (`TB-01`–`TB-05`)

| Trust Boundary | Crossing Scope | Threats Mapped | STRIDE Categories Covered | Threat Count | Highest Inherent Severity |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **TB-01** | Untrusted Internet ↔ Cloud Edge (`EXT-1`–`3` ↔ `P1`, `P2`) | `TM-01`–`TM-05` | Spoofing, Tampering, Information disclosure, Denial of service | 5 | **Critical** (`20` — `TM-02`) |
| **TB-02** | Cloud Edge ↔ Private App Tier (`P1`, `P2` ↔ `P3`–`P6`) | `TM-06`–`TM-10` | Tampering, Repudiation, Denial of service, Elevation of privilege | 5 | **Critical** (`20` — `TM-06`) |
| **TB-03** | Private App Tier ↔ Isolated Data Tier (`P3`–`P5` ↔ `DS1`–`DS4`) | `TM-11`–`TM-15` | Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege | 5 | **High** (`15` — `TM-11`) |
| **TB-04** | Cloud Platform ↔ External Video Media Plane (`P6`, `EXT-1`, `EXT-2` ↔ `EXT-4`) | `TM-16`–`TM-18` | Spoofing, Information disclosure, Denial of service | 3 | **High** (`12` — `TM-16`) |
| **TB-05** | Cloud Platform ↔ External Pharmacy API (`P5` ↔ `EXT-5`) | `TM-19`–`TM-20` | Spoofing, Tampering | 2 | **High** (`15` — `TM-19`) |
| **Total** | **All 5 Trust Boundaries** | **`TM-01`–`TM-20`** | **All 6 STRIDE Categories (S:4, T:4, R:2, I:3, D:4, E:3)** | **20** | **4 Critical / 11 High / 5 Medium / 0 Low** |

### 5.3 Complete Boundary-Level STRIDE Threat Register (`TM-01`–`TM-20`)

*All 20 threats below have `status: "Mitigated"` and `hasOpenThreats: false` in [telehealth_threat_model.json](../threat-model/telehealth_threat_model.json).*

| Threat ID | Boundary | DFD Target | STRIDE Category | Threat Title | Linked MUC | Inherent L | Inherent I | Inherent Score | Inherent Severity | Mitigating Requirements |
| :--- | :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **TM-01** | `TB-01` | `P2` | Spoofing | Elderly Patient Account Takeover via Credential Stuffing or OTP Phishing | `MUC-01` | 4 | 4 | **16** | **Critical** | `REQ-01`, `REQ-03`, `REQ-13` |
| **TM-02** | `TB-01` | `P2` | Spoofing | Clinician Portal Account Takeover via AiTM Phishing or Session Hijack | `MUC-02` | 4 | 5 | **20** | **Critical** | `REQ-02`, `REQ-03`, `REQ-07` |
| **TM-03** | `TB-01` | `P1` | Denial of service | Volumetric / App-Layer DoS & Serverless Budget Exhaustion | `MUC-09` | 4 | 4 | **16** | **Critical** | `REQ-13`, `REQ-14` |
| **TM-04** | `TB-01` | `F10` | Information disclosure | ePHI Disclosure via Push/SMS Notifications or Lock-Screen Previews | `MUC-10` | 4 | 3 | **12** | **High** | `REQ-16`, `REQ-07` |
| **TM-05** | `TB-01` | `P1` | Tampering | API Parameter Tampering, Mass Assignment & Edge Injection | `MUC-07` | 3 | 4 | **12** | **High** | `REQ-12`, `REQ-13` |
| **TM-06** | `TB-02` | `P4` | Elevation of privilege | Cross-Patient EHR Snooping via BOLA / IDOR | `MUC-03` | 4 | 5 | **20** | **Critical** | `REQ-04`, `REQ-06`, `REQ-11` |
| **TM-07** | `TB-02` | `P4` | Elevation of privilege | Abuse of Emergency Break-Glass Override for Non-Emergency Lookup | `MUC-04` | 3 | 5 | **15** | **High** | `REQ-05`, `REQ-06`, `REQ-11` |
| **TM-08** | `TB-02` | `P4` | Repudiation | Repudiation of Break-Glass Override or Audit-Bypass Race Condition | `MUC-04` | 3 | 4 | **12** | **High** | `REQ-05`, `REQ-11` |
| **TM-09** | `TB-02` | `P5` | Tampering | Unauthorized Forgery or Role Bypass in e-Prescription Issuance | `MUC-06` | 2 | 5 | **10** | **High** | `REQ-02`, `REQ-05`, `REQ-10`, `REQ-12` |
| **TM-10** | `TB-02` | `P3` | Denial of service | Appointment Traffic Spike Cascading into Tier 1 EHR Availability | `MUC-09` | 3 | 3 | **9** | **Medium** | `REQ-13`, `REQ-14` |
| **TM-11** | `TB-03` | `DS1` | Information disclosure | Bulk ePHI Exfiltration via DB Snapshot Abuse or SQL Injection | `MUC-07`, `MUC-08` | 3 | 5 | **15** | **High** | `REQ-09`, `REQ-12`, `REQ-15` |
| **TM-12** | `TB-03` | `DS2` | Tampering | Malicious EHR Attachment Upload (Stored XSS / Polyglot Malware) | `MUC-07` | 3 | 4 | **12** | **High** | `REQ-09`, `REQ-12` |
| **TM-13** | `TB-03` | `DS3` | Repudiation | Rogue IT Admin Deleting or Altering 6-Year HIPAA Audit Logs | `MUC-08` | 2 | 5 | **10** | **High** | `REQ-06`, `REQ-11`, `REQ-15` |
| **TM-14** | `TB-03` | `DS4` | Elevation of privilege | Over-Privileged IAM Role or Static Secret Compromise | `MUC-08` | 2 | 5 | **10** | **High** | `REQ-09`, `REQ-15` |
| **TM-15** | `TB-03` | `F13` | Denial of service | Single Availability Zone Outage Disrupting Tier 1 EHR Access | `MUC-09` | 2 | 4 | **8** | **Medium** | `REQ-14` |
| **TM-16** | `TB-04` | `P6` | Spoofing | Unauthorized Video Room Hijacking via Token Replay or Guessing | `MUC-05` | 3 | 4 | **12** | **High** | `REQ-08`, `REQ-03` |
| **TM-17** | `TB-04` | `F20` | Information disclosure | Consultation Media Eavesdropping or Unconsented Cloud Recording | `MUC-05`, `MUC-10` | 2 | 4 | **8** | **Medium** | `REQ-07`, `REQ-08`, `REQ-16` |
| **TM-18** | `TB-04` | `EXT-4` | Denial of service | Video Media Plane Outage or Low-Bandwidth Drop Interrupting Consultation | `MUC-09` | 3 | 2 | **6** | **Medium** | `REQ-14` |
| **TM-19** | `TB-05` | `F22` | Tampering | In-Transit e-Prescription Dosage Tampering or Replay Dispensing | `MUC-06` | 3 | 5 | **15** | **High** | `REQ-10`, `REQ-07` |
| **TM-20** | `TB-05` | `EXT-5` | Spoofing | Rogue Pharmacy Endpoint Impersonation Harvesting e-Prescriptions | `MUC-06` | 2 | 4 | **8** | **Medium** | `REQ-07`, `REQ-10`, `REQ-15` |

### 5.4 Attack Tree Analysis — Unauthorized Mass Exfiltration of ePHI (`>= 500` Records)

Because an unauthorized breach of `>= 500` patient records triggers mandatory public HHS/OCR and media notification under the HIPAA Breach Notification Rule (45 CFR §164.408), [attack_tree.drawio](../diagrams/attack_tree.drawio) models all realistic multi-step paths to mass ePHI exfiltration using explicit `AND` / `OR` logic gates:

| Attack Vector | Gate Structure | Leaf Attack Steps | Architectural Cut-Off Controls | Cut-Set Result |
| :--- | :---: | :--- | :--- | :---: |
| **Vector 1: Clinician Portal Compromise & EHR Harvest** | `AND` (`1A` + `OR(1B-i, 1B-ii)`) | `1A` AiTM phishing/token theft; `1B-i` BOLA enumeration; `1B-ii` Break-Glass loop across 500 patients | `1A`: `[BLOCKED: REQ-02, REQ-03, REQ-07]`; `1B-i`: `[BLOCKED: REQ-04, REQ-06, REQ-11]`; `1B-ii`: `[BLOCKED: REQ-05, REQ-06, REQ-11]` | **Cut Off (Defense-in-Depth)** |
| **Vector 2: Public API / Injection Dump of RDS** | `AND` (`2A` + `2B`) | `2A` Bypass WAF & OpenAPI schema; `2B` SQLi / malicious PDF payload | `2A`: `[BLOCKED: REQ-12, REQ-13]`; `2B`: `[BLOCKED: REQ-12, REQ-09]` | **Cut Off (Dual-Layer)** |
| **Vector 3: Rogue IT Admin Cloud Exfiltration** | `AND` (`3A` + `3B`) + Separate Dashed Callout | `3A` Copy RDS snapshot / S3 ePHI; `3B` Bypass KMS CMK decrypt *(Post-exfiltration cover-up attempt to erase S3 WORM logs is modeled separately as a dashed non-repudiation callout from `3A`, since WORM prevents cover-up/repudiation rather than initial exfiltration)* | `3A`: `[BLOCKED: REQ-15]`; `3B`: `[BLOCKED: REQ-09, REQ-15]`; *Post-Exfiltration Cover-Up Callout (`TM-13`)*: `[BLOCKED: REQ-11, REQ-06]` | **Cut Off (Dual-Layer SoD + WORM Non-Repudiation)** |
| **Vector 4: Partner, Media & Outbound Channel Harvest** | `OR` (`4A`, `4B`) | `4A` Spoof External Pharmacy API; `4B` Scrape logs, notifications, or unconsented video recordings | `4A`: `[BLOCKED: REQ-07, REQ-10, REQ-15]`; `4B`: `[BLOCKED: REQ-08, REQ-11, REQ-16]` | **Cut Off (Every Leaf)** |

*Result:* Every leaf node across all four branches is explicitly terminated by verifiable security requirements (`[BLOCKED: REQ-xx]`), ensuring zero unmitigated paths to `>= 500`-record ePHI exfiltration.


---

## Section 6: Applied Secure Design Principles & Clark-Wilson Integrity

### 6.1 Applied Saltzer & Schroeder (1975) Secure Design Principles (`SDP-01`–`SDP-07`)

Each principle below is engineered directly into concrete AWS and Telehealth Platform components with verifiable traceability to `REQ-01`–`REQ-16`, `TM-01`–`TM-20`, and `ADR-01`–`ADR-05`:

| Principle ID | Saltzer & Schroeder Principle | Concrete Telehealth & AWS Realization | Primary Threats Mitigated | Mapped REQs & ADRs |
| :--- | :--- | :--- | :--- | :--- |
| **SDP-01** | **Least Privilege** | Each private microservice (`P3`–`P6`) runs under a single-purpose IAM execution role restricted to its exact tables/buckets/VPC endpoints. AWS KMS key policies allow `kms:Sign` exclusively for `P5` and `kms:Decrypt` for `P4` while placing an `ExplicitDeny` on IT Admins (`STKH-03`). Emergency Break-Glass JWTs (`F9`) are restricted to a single `patient_id`, `readonly: true`, and `30 min` TTL. | `TM-06`, `TM-07`, `TM-09`, `TM-11`, `TM-14` | `REQ-04`, `REQ-05`, `REQ-15` / `ADR-02`, `ADR-03` |
| **SDP-02** | **Defence in Depth** | Five layered controls protect ePHI across `TB-01`–`TB-05`: (1) CloudFront + AWS WAF OWASP rules (`P1`); (2) Cognito AAL2/AAL3 JWT verification (`P2`); (3) Private VPC subnets with Security Groups & zero internet route on `DS1`–`DS4`; (4) Server-side ABAC + 100% parameterized SQL; (5) KMS CMK AES-256 encryption + 6-year S3 Object Lock WORM (`DS3`). As verified in [attack_tree.drawio](../diagrams/attack_tree.drawio), bypassing any single layer never yields bulk ePHI (`>= 500` records). | `TM-02`, `TM-03`, `TM-04`, `TM-05`, `TM-11`, `TM-12`, `TM-17`, `TM-19`, `TM-20` | `REQ-07`, `REQ-09`, `REQ-12`, `REQ-13` / `ADR-02`, `ADR-03`, `ADR-04`, `ADR-05` |
| **SDP-03** | **Fail-Safe Defaults** | EHR access (`P4`) defaults to deny (`HTTP 403`) absent an active care-team link in `DS1`. Emergency Break-Glass fails **closed**: if the synchronous `DS3` S3 WORM `PutObject` fails or times out, `P4` aborts (`HTTP 503`, `0` JWTs minted, `0` ePHI returned). API Gateway rejects unknown JSON keys (`additionalProperties: false`); S3 Block Public Access is enforced account-wide; Amazon Chime SDK server-side recording defaults to `disabled`. | `TM-05`, `TM-06`, `TM-07`, `TM-08`, `TM-12`, `TM-13`, `TM-17` | `REQ-04`, `REQ-05`, `REQ-08`, `REQ-11`, `REQ-12` / `ADR-02`, `ADR-04` |
| **SDP-04** | **Complete Mediation** | Every external call (`F1`–`F3`) must traverse `P1` (WAF + API Gateway JWT signature/expiry/audience authorizer + OpenAPI schema validation) with zero direct public access to `P3`–`P6` or `DS1`–`DS4`. Every EHR read/write (`F6`/`F13`), Break-Glass request, and video join-token request (`F8`) re-evaluates live authorization state against `DS1` and token revocation lists rather than trusting cached client claims. | `TM-01`, `TM-02`, `TM-05`, `TM-06`, `TM-09`, `TM-16` | `REQ-03`, `REQ-04`, `REQ-08`, `REQ-12` / `ADR-01`, `ADR-02` |
| **SDP-05** | **Psychological Acceptability** | Directly resolves `CR-03`: elderly and low-tech patients (`STKH-01`) sign in using 1–2 tap **NIST AAL2 synced passkeys** unlocked by native Face ID/Touch ID/Fingerprint, eliminating complex passwords and paper sticky-note workarounds. Clinicians (`STKH-02`) use single-touch FIDO2 hardware keys (`AAL3`) integrated cleanly into the Doctor Web Portal without multi-code OTP fatigue. | `TM-01`, `TM-02` | `REQ-01`, `REQ-02` / `ADR-01` |
| **SDP-06** | **Separation of Privilege** | High-impact clinical and administrative actions require multiple independent conditions/actors: (1) Break-Glass (`CR-01`) requires structured reason code **+** live FIDO2 AAL3 touch **+** synchronous WORM ETag **+** independent `<60s` Privacy Officer review (`STKH-03`); (2) KMS key policy separates IT Ops from ePHI decryption; (3) e-Prescribing separates clinician order (`STKH-02`), KMS signing TP (`P5`/`DS4`), and External Pharmacy verification (`EXT-5`). | `TM-07`, `TM-08`, `TM-09`, `TM-11`, `TM-13`, `TM-14`, `TM-19`, `TM-20` | `REQ-05`, `REQ-06`, `REQ-10`, `REQ-15` / `ADR-02`, `ADR-03`, `ADR-04` |
| **SDP-07** | **Economy of Mechanism** | Directly resolves `CR-02`: leveraging managed AWS PaaS/serverless primitives (Cognito, API Gateway, Lambda/Fargate, Multi-AZ RDS PostgreSQL, S3 Object Lock, KMS, Chime SDK under BAA) eliminates custom cryptography, self-hosted WebRTC TURN/MCU fleets, and multi-region active-active database synchronization—minimizing security surface area while holding spend to `~$316/month` (`$250–$400/month` ceiling). | `TM-03`, `TM-10`, `TM-15`, `TM-18` | `REQ-13`, `REQ-14` *(arch. simplification: `REQ-08`, `REQ-15`)* / `ADR-05` |

---

### 6.2 Formal Clark-Wilson (1987) Integrity Model — e-Prescription Workflow

Because a forged, altered, or replayed controlled-substance (e.g., Schedule II) prescription creates direct patient harm (`Impact = 5`), the e-Prescription subsystem (`P5`, `DS1`, `DS3`, `DS4`, `EXT-5`) enforces formal **Clark-Wilson Integrity** (`REQ-10`, `ADR-03`, `ADR-04`):

#### 6.2.1 Data Classification (CDIs vs. UDIs)

| Clark-Wilson Entity | Telehealth Artifact | Storage / Transit Location | Integrity Guarantee |
| :--- | :--- | :--- | :--- |
| **UDI-1** (Unconstrained Data Item) | Raw prescription form JSON submitted by Doctor Web Portal (`EXT-2`) | Ingress flow `F2` → `P1` → `F7` | Untrusted until validated by `TP-1`; cannot be written directly to `DS1` or dispatched to `EXT-5`. |
| **UDI-2** (Unconstrained Data Item) | Raw dispensing acknowledgment payload from External Pharmacy (`EXT-5`) | Partner callback `F22` → `P5` | Untrusted until mTLS identity, prescription UUID, and nonce match an active `SIGNED` CDI. |
| **CDI-1** (Constrained Data Item) | **Canonical e-Prescription Record:** `{prescription_id, monotonic_nonce, patient_id, clinician_npi_dea, drug_rxnorm_code, dosage, quantity, refills, utc_timestamp, state ∈ {DRAFT, SIGNED, DISPENSED}, ecdsa_p256_sig, worm_audit_etag}` | `DS1` (RDS PostgreSQL Multi-AZ) & mTLS flow `F22` | Modifiable **only** through certified Transformation Procedures (`TP-1`, `TP-2`, `TP-3`); cryptographically bound by AWS KMS ECDSA P-256 signature. |
| **CDI-2** (Constrained Data Item) | **Immutable e-Prescription Audit Entry** (SHA-256 hash-chained JSON with `prescription_id`, actor NPI, action, timestamp, signature digest) | `DS3` (S3 Object Lock Compliance Mode, 6-year WORM) | Append-only; non-deletable even by AWS root (`REQ-11`). |

#### 6.2.2 Certified Transformation Procedures (`TP-1`–`TP-3`) & Integrity Verification Procedures (`IVP-1`–`IVP-2`)

| Procedure | Component(s) | Clark-Wilson Rule | Exact Security & State Transition Behavior |
| :--- | :--- | :---: | :--- |
| **TP-1: Validate & Upgrade UDI → `DRAFT` CDI** | `P1` + `P5` + `DS1` | **C5** (UDI validation) & **C2** (Valid state) | Verifies caller JWT has `role == clinician`, `aal == AAL3`, valid licensed `NPI/DEA` claim, and `readonly != true` (blocks Break-Glass JWTs). Validates `UDI-1` against strict OpenAPI allowlist, clinical dosage range bounds, and active care-team link in `DS1`, then persists `CDI-1` in `state = DRAFT`. |
| **TP-2: Cryptographic Sign & Seal (`DRAFT` → `SIGNED`)** | `P5` + `DS4` + `P4` (`F15` → `DS3`) + `DS1` | **C2** & **C4** (Mandatory append-only log) | Assigns unique monotonic `nonce`, serializes canonical JSON, computes SHA-256 digest, invokes AWS KMS `kms:Sign` (`ECDSA_SHA_256` on P-256 CMK via `F17`), submits `CDI-2` synchronously via the centralized fail-closed audit writer in `P4` (`F15` → `DS3` S3 WORM), and atomically updates `CDI-1` to `state = SIGNED` (`F16`). |
| **TP-3: mTLS Dispatch & Single-Dispense Lock (`SIGNED` → `DISPENSED`)** | `P5` + `EXT-5` + `DS1` + `P4` (`F15` → `DS3`) | **C2**, **C4**, **E2** | Transmits signed `CDI-1` over Mutual TLS (`F22`, auto-rotated client cert from `DS4`). Upon verified pharmacy ACK (`UDI-2`), executes atomic compare-and-swap `UPDATE prescriptions SET state='DISPENSED' WHERE prescription_id=$1 AND state='SIGNED'` (`F16`) and submits `CDI-2` via the centralized fail-closed audit writer in `P4` (`F15` → `DS3` S3 WORM). Any replay attempt returns `HTTP 409 Conflict`. |
| **IVP-1: Pre-Dispense Signature & Nonce Verification** | `EXT-5` (External Pharmacy API) | **C1** (Verify CDI integrity) | Before dispensing medication, the pharmacy verifies `ecdsa_p256_sig` against the clinic's pinned AWS KMS public key, confirms `prescription_id`/`nonce` has never been filled, and rejects tampered payloads immediately. |
| **IVP-2: Automated Ledger-to-WORM Reconciliation** | Scheduled Verification Lambda (`DS1` ↔ `DS3` ↔ `DS4`) | **C1** (Continuous integrity audit) | Nightly job verifies 100% of `SIGNED`/`DISPENSED` rows in `DS1` have valid ECDSA P-256 signatures and corresponding hash-chained `CDI-2` entries in `DS3` WORM; any mismatch triggers an immediate `<60s` Privacy Officer & Security alert (`REQ-06`). |

#### 6.2.3 Clark-Wilson Separation of Duty Matrix (Rule **C3** & **E1–E4**)

| Role / Triple Subject | `TP-1` (Draft) | `TP-2` (KMS Sign) | `TP-3` (Dispense ACK) | `DS4` KMS Key Admin | `DS3` WORM Delete | Enforcement Mechanism |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Clinician (`STKH-02`, Standard AAL3)** | **Allowed** | **Trigger Only** (via `P5`) | Denied | Denied | Denied | Cognito AAL3 NPI/DEA claims; zero direct KMS key access |
| **Clinician (`STKH-02`, Break-Glass JWT)** | **Denied** | **Denied** | Denied | Denied | Denied | `readonly: true` claim enforced at `P1` & `P5` (`CR-01`) |
| **External Pharmacy (`STKH-04` / `EXT-5`)** | Denied | Denied | **Allowed** (mTLS Verify + ACK) | Denied | Denied | Pinned mTLS client cert + `IVP-1` ECDSA verification (`TB-05`) |
| **IT / Cloud Admin (`STKH-03`)** | Denied | Denied | Denied | Key Lifecycle Only (**No `kms:Sign`/`Decrypt`**) | **Denied (Compliance Lock)** | KMS Key Policy `ExplicitDeny` (`REQ-15`) + S3 Object Lock (`REQ-11`) |
| **Privacy Officer / Auditor (`STKH-03`/`04`)** | Denied | Denied | Denied | Read-Only Policy Audit | Read-Only Verification | `IVP-2` reports & immutable WORM read access (`REQ-11`) |


---

## Section 7: Security Verification Plan

Because this is a design-phase security architecture, every security requirement (`REQ-01`–`REQ-16`) is paired with concrete pre-production verification gates and recurring operational drills to be executed during implementation and HIPAA compliance readiness:

| Verification ID | Verification Activity & Tooling | Target Scope / Endpoint | Requirements Verified | Pass / Fail Acceptance Gate | Execution Cadence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VER-01** | **SAST, SCA & IaC Policy-as-Code** (`Semgrep`, `Trivy`, `Checkov`, `IAM Access Analyzer`) | Microservices `P3`–`P6`, Terraform/CloudFormation, KMS & IAM policies | `REQ-09`, `REQ-12`, `REQ-15` | `0` Critical/High CVEs; `0` dynamic SQL concatenations; `0` hardcoded secrets; 100% RDS/S3 resources reference KMS CMKs with `KeyRotationEnabled = true`; IT Admin IAM simulation returns `ExplicitDeny` on EHR `kms:Decrypt`. | Every CI/CD PR & release build |
| **VER-02** | **DAST & BOLA/IDOR API Penetration Testing** (`OWASP ZAP`, automated multi-tenant test harness) | `GET/PUT /patients/{id}/records`, `/appointments/{id}`, `/prescriptions` (`P1` → `P4`/`P5`) | `REQ-04`, `REQ-06`, `REQ-12` | Substituting another `patient_id` with a valid Patient or unassigned Clinician JWT returns `HTTP 403` in 100% of cases; `>= 5` synthetic `403` probes within 5 minutes fire `< 60s` Privacy Officer alert; unknown JSON keys rejected (`HTTP 400`). | Pre-release + Quarterly pen-test |
| **VER-03** | **Elderly Passkey UX & Rate-Limit Verification** (WebAuthn conformance harness + auth load test) | Patient Mobile App login & `/auth/recovery` (`P1` → `P2`); Doctor Portal login | `REQ-01`, `REQ-02`, `REQ-03`, `REQ-13` | Patient synced passkey completes in `<= 2` taps with `0` password prompts; 6th failed fallback recovery attempt in 15 min returns `HTTP 429` with progressive lockout; password-only or SMS/TOTP-only clinician/admin login rejected (`HTTP 403`); revoked JWT rejected in `<= 5s`. | Pre-release + Every auth change |
| **VER-04** | **Break-Glass `< 60s` Alert & Fail-Closed Chaos Drill** (Fault injection + end-to-end timing probe) | `POST /break-glass` (`P4` → `P2` → `DS3` → SNS `F11`) | `REQ-05`, `REQ-06`, `REQ-11` | **Fail-Closed Test:** Injecting S3 `PutObject` failure/timeout on `DS3` returns `HTTP 503`, `0` JWTs minted, `0` ePHI leaked. **Nominal Test:** Fresh AAL3 FIDO2 touch produces WORM ETag, Privacy Officer alert in `< 60s`, `HTTP 403` on writes or 2nd `patient_id`, and hard expiry at `t = 30 min`. | Pre-release + Monthly GameDay |
| **VER-05** | **Clark-Wilson e-Prescription Tampering & Anti-Replay Suite** (Automated cryptographic & mTLS harness) | `P5` (`TP-1`–`TP-3`) ↔ `DS4` (KMS) ↔ `EXT-5` Pharmacy Sandbox (`F22`) | `REQ-07`, `REQ-10`, `REQ-12` | Flipping 1 byte of dosage/quantity fails `IVP-1` ECDSA P-256 verification; Break-Glass JWT attempting `POST /prescriptions` returns `HTTP 403`; replaying a `DISPENSED` prescription UUID returns `HTTP 409 Conflict`; pharmacy connection without valid pinned mTLS client cert fails TLS handshake. | Every release + Partner onboarding |
| **VER-06** | **S3 WORM Immutability, Malware Upload & Zero-ePHI Log Audit** (`AWS CLI` negative tests, EICAR upload, regex PII scanner) | `DS2` (S3 ePHI), `DS3` (S3 Object Lock WORM), CloudWatch Logs, `F10` Push/SMS | `REQ-11`, `REQ-12`, `REQ-15`, `REQ-16` | Root/Admin `DeleteObject` and retention-shortening calls on `DS3` fail with `AccessDenied`; polyglot/EICAR attachment upload rejected (`HTTP 415`); automated PII/PHI scan detects `0` ePHI fields in CloudWatch logs and `F10` push/SMS payloads; nightly `IVP-2` confirms 100% `DS1` ↔ `DS3` parity. | Pre-release + Monthly HIPAA audit |
| **VER-07** | **RDS Multi-AZ Failover, Edge DoS & Tier-3 Video Degradation Drill** (AWS FIS / RDS Reboot-with-Failover + load generator) | `DS1` (RDS Multi-AZ), `P1` (WAF/API GW), `P6` + `EXT-4` (Chime SDK) | `REQ-08`, `REQ-13`, `REQ-14` | Forced RDS Primary AZ failover promotes standby in `<= 60s` (`RTO <= 15m`, `RPO <= 5m`) while preserving Tier 1 EHR/Break-Glass; synthetic bot flood blocked at WAF/API GW (`HTTP 429`/`403`) without triggering `$400/mo` budget ceiling; simulated Chime video drop switches seamlessly to audio-only/PSTN; expired video token rejected (`HTTP 403`). | Quarterly Disaster Recovery drill |

---

## Section 8: Master End-to-End Traceability Matrix

### 8.1 Complete Traceability Matrix (`RISK` ↔ `TM` ↔ `TB` ↔ `STKH` ↔ `MUC` ↔ `REQ` ↔ `SDP` ↔ `ADR`)

Every row below maintains 100% deterministic parity across [architecture_document.md](architecture_document.md), [decision_log.md](decision_log.md), [telehealth_threat_model.json](../threat-model/telehealth_threat_model.json), and [risk_register.xlsx](../risk-register/risk_register.xlsx):

| Risk ID | Threat ID | Boundary | Stakeholder(s) | Misuse Case(s) | Mitigating REQs | Applied SDPs | Mitigating ADRs | Inherent (L×I) | Residual (L×I) |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| **RISK-01** | `TM-01` | `TB-01` | `STKH-01` | `MUC-01` | `REQ-01`, `REQ-03`, `REQ-13` | `SDP-04`, `SDP-05` | `ADR-01` | **Critical** (16) | **Low** (3) |
| **RISK-02** | `TM-02` | `TB-01` | `STKH-02` | `MUC-02` | `REQ-02`, `REQ-03`, `REQ-07` | `SDP-02`, `SDP-04`, `SDP-05` | `ADR-01`, `ADR-03` | **Critical** (20) | **Low** (4) |
| **RISK-03** | `TM-03` | `TB-01` | `STKH-01`, `STKH-02`, `STKH-03` | `MUC-09` | `REQ-13`, `REQ-14` | `SDP-02`, `SDP-07` | `ADR-05` | **Critical** (16) | **Low** (4) |
| **RISK-04** | `TM-04` | `TB-01` | `STKH-01`, `STKH-04` | `MUC-10` | `REQ-16`, `REQ-07` | `SDP-02` | `ADR-03`, `ADR-04` | **High** (12) | **Low** (2) |
| **RISK-05** | `TM-05` | `TB-01` | `STKH-01`, `STKH-02` | `MUC-07` | `REQ-12`, `REQ-13` | `SDP-02`, `SDP-03`, `SDP-04` | `ADR-02`, `ADR-05` | **High** (12) | **Low** (3) |
| **RISK-06** | `TM-06` | `TB-02` | `STKH-01`, `STKH-02` | `MUC-03` | `REQ-04`, `REQ-06`, `REQ-11` | `SDP-01`, `SDP-03`, `SDP-04` | `ADR-02`, `ADR-04` | **Critical** (20) | **Low** (4) |
| **RISK-07** | `TM-07` | `TB-02` | `STKH-01`, `STKH-02`, `STKH-03` | `MUC-04` | `REQ-05`, `REQ-06`, `REQ-11` | `SDP-01`, `SDP-03`, `SDP-06` | `ADR-02`, `ADR-04` | **High** (15) | **Medium** (6) |
| **RISK-08** | `TM-08` | `TB-02` | `STKH-02`, `STKH-03` | `MUC-04` | `REQ-05`, `REQ-11` | `SDP-03`, `SDP-06` | `ADR-02`, `ADR-04` | **High** (12) | **Low** (2) |
| **RISK-09** | `TM-09` | `TB-02` | `STKH-02`, `STKH-04` | `MUC-06` | `REQ-02`, `REQ-05`, `REQ-10`, `REQ-12` | `SDP-01`, `SDP-04`, `SDP-06` | `ADR-01`, `ADR-02`, `ADR-03` | **High** (10) | **Low** (4) |
| **RISK-10** | `TM-10` | `TB-02` | `STKH-01`, `STKH-02`, `STKH-03` | `MUC-09` | `REQ-13`, `REQ-14` | `SDP-07` | `ADR-05` | **Medium** (9) | **Low** (2) |
| **RISK-11** | `TM-11` | `TB-03` | `STKH-01`, `STKH-03`, `STKH-04` | `MUC-07`, `MUC-08` | `REQ-09`, `REQ-12`, `REQ-15` | `SDP-01`, `SDP-02`, `SDP-06` | `ADR-02`, `ADR-03` | **High** (15) | **Low** (4) |
| **RISK-12** | `TM-12` | `TB-03` | `STKH-01`, `STKH-02` | `MUC-07` | `REQ-09`, `REQ-12` | `SDP-02`, `SDP-03` | `ADR-02`, `ADR-03` | **High** (12) | **Low** (3) |
| **RISK-13** | `TM-13` | `TB-03` | `STKH-03`, `STKH-04` | `MUC-08` | `REQ-06`, `REQ-11`, `REQ-15` | `SDP-03`, `SDP-06` | `ADR-04` | **High** (10) | **Low** (2) |
| **RISK-14** | `TM-14` | `TB-03` | `STKH-03` | `MUC-08` | `REQ-09`, `REQ-15` | `SDP-01`, `SDP-06` | `ADR-02`, `ADR-03` | **High** (10) | **Low** (4) |
| **RISK-15** | `TM-15` | `TB-03` | `STKH-01`, `STKH-02`, `STKH-03` | `MUC-09` | `REQ-14` | `SDP-07` | `ADR-05` | **Medium** (8) | **Low** (4) |
| **RISK-16** | `TM-16` | `TB-04` | `STKH-01`, `STKH-02` | `MUC-05` | `REQ-08`, `REQ-03` | `SDP-04` | `ADR-01`, `ADR-02` | **High** (12) | **Low** (3) |
| **RISK-17** | `TM-17` | `TB-04` | `STKH-01`, `STKH-02`, `STKH-04` | `MUC-05`, `MUC-10` | `REQ-07`, `REQ-08`, `REQ-16` | `SDP-02`, `SDP-03` | `ADR-03`, `ADR-04` | **Medium** (8) | **Low** (3) |
| **RISK-18** | `TM-18` | `TB-04` | `STKH-01`, `STKH-02` | `MUC-09` | `REQ-14` | `SDP-07` | `ADR-05` | **Medium** (6) | **Low** (2) |
| **RISK-19** | `TM-19` | `TB-05` | `STKH-02`, `STKH-04` | `MUC-06` | `REQ-10`, `REQ-07` | `SDP-02`, `SDP-06` | `ADR-03`, `ADR-04` | **High** (15) | **Low** (4) |
| **RISK-20** | `TM-20` | `TB-05` | `STKH-02`, `STKH-04` | `MUC-06` | `REQ-07`, `REQ-10`, `REQ-15` | `SDP-02`, `SDP-06` | `ADR-03`, `ADR-04` | **Medium** (8) | **Low** (3) |

### 8.2 Deterministic Coverage Verification

| ID Category | Defined Range | Total Count | Mapped in Matrix | Orphan IDs | Audit Status |
| :--- | :--- | :---: | :---: | :---: | :---: |
| Stakeholders | `STKH-01` – `STKH-04` | 4 | 4 / 4 (100%) | 0 | Verified |
| Misuse Cases | `MUC-01` – `MUC-10` | 10 | 10 / 10 (100%) | 0 | Verified |
| Security Requirements | `REQ-01` – `REQ-16` | 16 | 16 / 16 (100%) | 0 | Verified |
| Trust Boundaries | `TB-01` – `TB-05` | 5 | 5 / 5 (100%) | 0 | Verified |
| STRIDE Threats | `TM-01` – `TM-20` | 20 | 20 / 20 (100%) | 0 | Verified |
| Risk Register Entries | `RISK-01` – `RISK-20` | 20 | 20 / 20 (100%) | 0 | Verified |
| Secure Design Principles | `SDP-01` – `SDP-07` | 7 | 7 / 7 (100%) | 0 | Verified |
| Architecture Decision Records | `ADR-01` – `ADR-05` | 5 | 5 / 5 (100%) | 0 | Verified |

*Aggregate Risk Reduction Summary:* Inherent `4 Critical, 11 High, 5 Medium, 0 Low` (total score `246`) → Residual `0 Critical, 0 High, 1 Medium, 19 Low` (total score `66`, **`73.2%` aggregate score reduction**; `RISK-07` Break-Glass insider intent `2×3=6` is the single remaining Medium risk).
