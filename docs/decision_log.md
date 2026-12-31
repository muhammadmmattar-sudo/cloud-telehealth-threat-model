# Architectural Decision Log (`ADR-01`–`ADR-05`)

**Project:** Cloud-Hosted Telehealth Platform (SSDD Design-Phase Security Architecture)  
**Compliance Baseline:** HIPAA Security Rule (45 CFR Part 164 Subpart C), OWASP ASVS 5.0.0 (Level 2), NIST SP 800-63-4 / 800-63B-4, Saltzer & Schroeder (1975), Clark-Wilson (1987)  
**Traceability:** 100% aligned with `docs/architecture_document.md`, `threat-model/telehealth_threat_model.json`, and `risk-register/risk_register.xlsx`.

---

## ADR Summary Index

| ADR ID | Decision Title | Primary Conflict(s) | Primary Requirements | Mapped Threats / Risks | Mapped SDPs | Status |
| :--- | :--- | :---: | :--- | :--- | :--- | :---: |
| **ADR-01** | Authentication Pattern (Cognito + OIDC + Persona-Split Adaptive Auth) | `CR-03` | `REQ-01`, `REQ-02`, `REQ-03` | `TM-01`/`RISK-01`, `TM-02`/`RISK-02`, `TM-09`/`RISK-09`, `TM-16`/`RISK-16` | `SDP-04`, `SDP-05` | Accepted |
| **ADR-02** | Authorisation Pattern (Server-Side RBAC + ABAC + Break-Glass Override) | `CR-01` | `REQ-04`, `REQ-05`, `REQ-12`, `REQ-15` | `TM-05`/`RISK-05`, `TM-06`/`RISK-06`, `TM-07`/`RISK-07`, `TM-08`/`RISK-08`, `TM-09`/`RISK-09`, `TM-11`/`RISK-11`, `TM-12`/`RISK-12`, `TM-14`/`RISK-14`, `TM-16`/`RISK-16` | `SDP-01`, `SDP-02`, `SDP-03`, `SDP-04`, `SDP-06` | Accepted |
| **ADR-03** | Encryption Pattern (TLS 1.3 + mTLS + Envelope Encryption & ECDSA Signing via AWS KMS) | `CR-01` | `REQ-07`, `REQ-08`, `REQ-09`, `REQ-10`, `REQ-12`, `REQ-15`, `REQ-16` | `TM-02`/`RISK-02`, `TM-04`/`RISK-04`, `TM-09`/`RISK-09`, `TM-11`/`RISK-11`, `TM-12`/`RISK-12`, `TM-14`/`RISK-14`, `TM-17`/`RISK-17`, `TM-19`/`RISK-19`, `TM-20`/`RISK-20` | `SDP-01`, `SDP-02`, `SDP-06` | Accepted |
| **ADR-04** | Logging & Auditing Pattern (Centralized Immutable S3 Object Lock WORM + Redacted CloudWatch) | `CR-01` | `REQ-05`, `REQ-06`, `REQ-11`, `REQ-16` | `TM-04`/`RISK-04`, `TM-06`/`RISK-06`, `TM-07`/`RISK-07`, `TM-08`/`RISK-08`, `TM-13`/`RISK-13`, `TM-17`/`RISK-17`, `TM-19`/`RISK-19`, `TM-20`/`RISK-20` | `SDP-02`, `SDP-03`, `SDP-06` | Accepted |
| **ADR-05** | High Availability & Cost-Capped Resilience (Single-Region Multi-AZ Serverless/PaaS + 3-Tier Graceful Degradation + WAF/Concurrency Caps) | `CR-02` | `REQ-13`, `REQ-14` | `TM-03`/`RISK-03`, `TM-05`/`RISK-05`, `TM-10`/`RISK-10`, `TM-15`/`RISK-15`, `TM-18`/`RISK-18` | `SDP-02`, `SDP-07` | Accepted |

---

## ADR-01: Authentication Pattern (Cognito + OIDC + Persona-Split Adaptive Auth)

- **Status:** Accepted
- **Conflict Resolved:** `CR-03` (Easy Login for Elderly Patients vs. Strong Authentication)
- **Mapped IDs:** `REQ-01`, `REQ-02`, `REQ-03` | `TM-01`, `TM-02`, `TM-09`, `TM-16` (`RISK-01`, `RISK-02`, `RISK-09`, `RISK-16`) | `SDP-04`, `SDP-05`

### Context
The platform serves two sharply contrasting user personas across untrusted public networks (`TB-01`): elderly/low-tech patients (`STKH-01`) accessing personal health records on mobile devices, and licensed physicians (`STKH-02`) plus IT/Privacy Officers (`STKH-03`) holding broad multi-patient EHR and prescribing authority. Uniformly imposing hardware tokens on elderly patients causes care abandonment, whereas password + SMS OTP for doctors leaves high-impact prescribing accounts exposed to Adversary-in-the-Middle (AiTM) phishing (`TM-02`). Meanwhile, custom identity servers violate our ~$250–$400/month cloud budget (`CR-02`).

### Decision
Adopt **Amazon Cognito (HIPAA BAA-eligible, OIDC/OAuth 2.0)** implementing **Persona-Split Adaptive Authentication** aligned to **NIST SP 800-63B-4**:
1. **Patients (`STKH-01`):** Primary login uses **NIST AAL2 synced passkeys** (WebAuthn synced via iCloud Keychain / Google Password Manager) unlocked by native device biometrics (1–2 taps, zero passwords). Account recovery uses a strictly rate-limited fallback (`<= 5` attempts / 15 min, progressive lockout, `HTTP 429` WAF enforcement, secondary DOB/patient-ID check, and zero-ePHI security alert on new device enrollment).
2. **Clinicians & Admins (`STKH-02`, `STKH-03`):** Mandatory phishing-resistant **NIST AAL3 hardware FIDO2/WebAuthn security keys** with attestation verification; zero SMS/email fallback (lost keys require identity-proofed admin activation of a pre-enrolled backup hardware key).
3. **Token Hygiene:** Short-lived RS256/ES256 JWTs (`15 min` standard TTL; explicit `sub`, `role`, `aal`, `aud` claims), strict HIPAA inactivity logoff (`15 min` clinician / `30 min` patient), and immediate server-side revocation (`REQ-03`).

### Rejected Alternatives

| Rejected Alternative | Concrete Reasoning for Rejection |
| :--- | :--- |
| **Alt 1: Uniform Password + SMS/TOTP MFA for All Users** | Fails **elderly UX (`CR-03`)**—older patients struggle with complex passwords and 6-digit TOTP codes, driving password reuse, sticky-note storage, and high helpdesk lockout volume. Simultaneously fails **clinician security (`TM-02`)**—SMS and TOTP are vulnerable to SIM-swapping and real-time AiTM phishing proxies, unacceptable for DEA/NPI e-Prescribing accounts. |
| **Alt 2: Self-Hosted Keycloak / Identity Server on EC2 + Mandatory Hardware FIDO2 Keys for Patients** | Violates **budget (`CR-02`)**—running Multi-AZ HA Keycloak + dedicated DB/patching adds ~$180–$300/month in compute and engineering overhead versus Cognito's free tier (< 10,000 MAUs). Also fails **elderly UX (`CR-03`)**—shipping and managing physical USB/NFC FIDO2 tokens for thousands of elderly patients creates severe logistics friction and missed clinical appointments when tokens are lost. |

### Consequences & Trade-Offs
- **Positive:** Removes routine password friction for elderly patients (`SDP-05`), blocks AiTM phishing for clinicians (`TM-02` Critical → Low), and leverages Cognito's free tier (`$0` IdP license for ~2,025 MAUs).
- **Trade-Offs:** Clinics must budget one-time hardware key procurement (~$50–$70/clinician for primary + backup YubiKey FIPS) and maintain an identity-proofed recovery SOP for lost clinician keys. Legacy patient phones lacking WebAuthn biometrics rely on the rate-limited recovery path, requiring continuous WAF monitoring (`REQ-13`).

---

## ADR-02: Authorisation Pattern (Server-Side RBAC + ABAC + Break-Glass Override)

- **Status:** Accepted
- **Conflict Resolved:** `CR-01` (Patient Privacy vs. Emergency Doctor Access)
- **Mapped IDs:** `REQ-04`, `REQ-05`, `REQ-12`, `REQ-15` | `TM-05`, `TM-06`, `TM-07`, `TM-08`, `TM-09`, `TM-11`, `TM-12`, `TM-14`, `TM-16` (`RISK-05`–`RISK-09`, `RISK-11`, `RISK-12`, `RISK-14`, `RISK-16`) | `SDP-01`, `SDP-02`, `SDP-03`, `SDP-04`, `SDP-06`

### Context
HIPAA Minimum Necessary (45 CFR §164.502(b)) requires strict isolation so clinicians cannot browse unassigned patient charts (`TM-06`, BOLA/IDOR), while HIPAA Emergency Access (45 CFR §164.312(a)(2)(ii)) requires an immediate clinical override when an unscheduled or unconscious patient needs urgent care. Additionally, cloud infrastructure admins (`STKH-03`) must manage operations without holding plaintext access to ePHI (`TM-14`).

### Decision
Implement **Default-Deny Server-Side RBAC + ABAC** mediated across `P1` (API Gateway) and `P4`/`P5`/`P6`, augmented by a **Fail-Closed Controlled Break-Glass Workflow**:
1. **Standard Care Relationship (RBAC + ABAC):** Every EHR API call validates role (`patient` / `clinician` / `privacy_officer`) **and** live object attributes in `DS1` (`patient_id == token.sub` OR active `care_team`/`appointment_id` assignment). Missing or mismatched claims fail closed (`HTTP 403`).
2. **Controlled Break-Glass Override (`CR-01`):** Clinicians lacking a care-team link must submit: (a) enumerated emergency reason code + justification, (b) fresh NIST AAL3 hardware key touch (`auth_time < 60s`), and (c) wait for **fail-closed synchronous S3 WORM audit confirmation** (`ADR-04`). Only after HTTP 200 + ETag from `DS3` does `P4` request `P2` (`F9`) to mint a **30-minute, single-patient, read-only JWT** (`scope=break-glass:read:patient:{id}`, `readonly: true`) while firing a `<60s` Privacy Officer alert.
3. **IAM & Service Segregation:** Single-purpose microservice IAM roles (`P3`–`P6`), OpenAPI strict schema allowlists at `P1`, and KMS/IAM Segregation of Duties barring IT Admins from ePHI decryption (`REQ-15`).

### Rejected Alternatives

| Rejected Alternative | Concrete Reasoning for Rejection |
| :--- | :--- |
| **Alt 1: Open-Clinic RBAC (Any Verified Doctor Can View Any Patient Chart with Post-Hoc Logging)** | Directly violates **HIPAA Minimum Necessary** and leaves `TM-06` (BOLA/IDOR mass snooping) unmitigated. A single compromised clinician portal or curious insider could silently scrape `>= 500` patient charts before periodic log review detects the breach. |
| **Alt 2: Synchronous Dual-Person / Admin Pre-Approval Gate for Emergency Overrides** | Fails **clinical emergency safety (`CR-01`)**—forcing an ER or on-call telehealth physician treating an unconscious or anaphylactic patient to wait for a Clinic Admin or Privacy Officer to manually approve access introduces life-threatening delay (`Impact = 5`) during off-hours or holidays. |

### Consequences & Trade-Offs
- **Positive:** Blocks cross-patient BOLA (`TM-06` Critical → Low), prevents unaudited emergency overrides (`SDP-03`), enables sub-30-second clinician emergency access without external approval latency, and blocks Break-Glass sessions from issuing e-Prescriptions (`TM-09`).
- **Trade-Offs:** Retains a residual **Medium** risk (`RISK-07`, `2×3=6`) that a malicious clinician could enter a false emergency reason code for a single patient—acceptably bounded by read-only single-patient scope, 30-min expiry, immutable WORM proof, and `<60s` Privacy Officer alerting for mandatory 24-hour clinical audit.

---

## ADR-03: Encryption Pattern (TLS 1.3 + mTLS + Envelope Encryption & ECDSA Signing via AWS KMS)

- **Status:** Accepted
- **Conflict Resolved:** `CR-01` (ePHI Confidentiality & Clark-Wilson Prescription Integrity across BAA/Partner Boundaries)
- **Mapped IDs:** `REQ-07`, `REQ-08`, `REQ-09`, `REQ-10`, `REQ-12`, `REQ-15`, `REQ-16` | `TM-02`, `TM-04`, `TM-09`, `TM-11`, `TM-12`, `TM-14`, `TM-17`, `TM-19`, `TM-20` (`RISK-02`, `RISK-04`, `RISK-09`, `RISK-11`, `RISK-12`, `RISK-14`, `RISK-17`, `RISK-19`, `RISK-20`) | `SDP-01`, `SDP-02`, `SDP-06`

### Context
ePHI traverses public networks (`TB-01`), internal VPC tiers (`TB-02`, `TB-03`), an external WebRTC video plane (`TB-04`), and external pharmacy partners (`TB-05`). Beyond confidentiality at rest and in transit (HIPAA 45 CFR §164.312(a)(2)(iv) & (e)(2)(ii)), e-Prescriptions require non-repudiable cryptographic integrity so neither network attackers nor rogue endpoints can alter dosages or replay fills (`TM-19`, `TM-20`), and IT admins must be cryptographically unable to decrypt production RDS/S3 ePHI snapshots (`TM-11`).

### Decision
Standardize all transport, storage, and application-layer cryptography on **managed AWS KMS Customer-Managed Keys (CMKs)** and modern TLS:
1. **In Transit:** Enforce **TLS 1.3 only** with HSTS on `TB-01` edge endpoints; **DTLS-SRTP (AES-256)** encrypted media on HIPAA BAA-covered Amazon Chime SDK (`TB-04`); **Mutual TLS (mTLS / TLS 1.3)** with pinned partner CA validation and 30-day Secrets Manager-rotated client certs for External Pharmacy APIs (`TB-05`).
2. **At Rest (Envelope Encryption):** Separate AWS KMS CMKs (AES-256-GCM, annual automatic rotation) for `DS1` (RDS PostgreSQL + snapshots) and `DS2` (S3 ePHI attachments), accessed via VPC Interface Endpoints (`DS4`). KMS key policies enforce `ExplicitDeny` on `kms:Decrypt` for IT Administrator IAM roles (`SDP-06`).
3. **Clark-Wilson e-Prescription Signing:** Dedicated asymmetric AWS KMS CMK (**ECDSA P-256**, private key never leaves FIPS 140-3 KMS HSM boundary) invoked exclusively by `P5` (`F17`) to sign canonical prescription payloads + monotonic nonces, verified by External Pharmacies (`IVP-1`).

### Rejected Alternatives

| Rejected Alternative | Concrete Reasoning for Rejection |
| :--- | :--- |
| **Alt 1: Dedicated AWS CloudHSM Cluster** | Violates **budget (`CR-02`)**—a Multi-AZ HA CloudHSM cluster costs **~$2,200+/month** (~7× the entire platform budget) and increases operational complexity (`SDP-07`) with zero additional HIPAA compliance value over FIPS 140-3 validated AWS KMS CMKs (~$6/month). |
| **Alt 2: AWS-Managed Default Keys (`aws/rds`, `aws/s3`) + Application-Managed RSA Keys in Environment Variables** | Fails **Segregation of Duties (`REQ-15`, `SDP-06`)**—AWS-managed keys do not support custom key policies to deny IT Admins `kms:Decrypt` on production snapshots (`TM-11`). Storing e-Prescription signing keys in application memory/env vars creates catastrophic key exfiltration exposure (`TM-14`, `TM-19`). |

### Consequences & Trade-Offs
- **Positive:** Achieves FIPS-validated envelope encryption and HSM-backed ECDSA P-256 non-repudiation for `~$6/month`, blocks rogue admin snapshot decryption (`TM-11`), and prevents e-Prescription dosage tampering/replay (`TM-19` High → Low).
- **Trade-Offs:** External Pharmacy partners (`STKH-04`) must support mTLS client certificate rotation and ECDSA P-256 signature verification; onboarding new pharmacies requires an initial public-key & CA certificate exchange procedure.

---

## ADR-04: Logging & Auditing Pattern (Centralized Immutable S3 Object Lock WORM + Redacted CloudWatch)

- **Status:** Accepted
- **Conflict Resolved:** `CR-01` (Non-Repudiable 6-Year HIPAA Auditability & Real-Time Break-Glass Oversight)
- **Mapped IDs:** `REQ-05`, `REQ-06`, `REQ-11`, `REQ-16` | `TM-04`, `TM-06`, `TM-07`, `TM-08`, `TM-13`, `TM-17`, `TM-19`, `TM-20` (`RISK-04`, `RISK-06`–`RISK-08`, `RISK-13`, `RISK-17`, `RISK-19`, `RISK-20`) | `SDP-02`, `SDP-03`, `SDP-06`

### Context
HIPAA Security Rule mandates audit controls (45 CFR §164.312(b)), information system activity review (§164.308(a)(1)(ii)(D)), and **6-year log retention** (§164.316(b)(2)(i)). Two opposing failure modes must be solved simultaneously: (1) a rogue IT admin or attacker must be unable to delete or alter audit evidence (`TM-13`), and (2) verbose application logs and push/SMS alerts must never accidentally leak ePHI payloads (`TM-04`, `REQ-16`), all within our `$250–$400/month` budget (`CR-02`).

### Decision
Implement a **Dual-Pipeline Logging & Immutable Audit Architecture**:
1. **Immutable Security Audit Vault (`DS3`):** All authentication, EHR access, Break-Glass override, e-Prescription signing/dispensing, and admin actions write structured, **SHA-256 hash-chained JSON** records via S3 VPC Gateway Endpoint to **Amazon S3 with Object Lock in Compliance Mode (6-year retention)**—non-deletable and non-modifiable even by AWS account root. Break-Glass writes (`F15`) execute **synchronously and fail-closed** before token issuance (`ADR-02`).
2. **Real-Time Alerting (`< 60s` SLA):** Every Break-Glass write, `>= 5` EHR `HTTP 403` failures in 5 minutes, or GuardDuty/CloudTrail policy anomaly triggers an automated Amazon SNS alert (`F11`) to the Privacy Officer (`STKH-03`) in `< 60 seconds`.
3. **Redacted Operational Telemetry:** CloudWatch Logs capture only correlation IDs, HTTP status codes, latency, and error codes using mandatory ePHI redaction filters (zero patient names, diagnoses, medications, or DOBs in CloudWatch or outbound notifications). Older S3 WORM objects tier automatically to Glacier Instant Retrieval after 90 days (`~$8/month` total S3 spend).

### Rejected Alternatives

| Rejected Alternative | Concrete Reasoning for Rejection |
| :--- | :--- |
| **Alt 1: Self-Managed / Commercial SIEM (Splunk Cloud or OpenSearch Multi-AZ Cluster)** | Violates **budget (`CR-02`)**—a HIPAA-compliant Multi-AZ OpenSearch cluster or commercial SIEM ingestion license adds **$400–$900+/month** alone, exceeding the entire platform budget ceiling while increasing patching overhead (`SDP-07`). |
| **Alt 2: Standard CloudWatch Logs + Mutable S3 Bucket (Governance Mode or No Object Lock)** | Fails **insider tamper resistance (`TM-13`, `MUC-08`)**—a compromised root/IT Admin credential can delete CloudWatch log groups or bypass S3 Object Lock Governance Mode with `s3:BypassGovernanceRetention`, destroying forensic evidence required for HIPAA OCR audits. |

### Consequences & Trade-Offs
- **Positive:** Provides cryptographically tamper-evident 6-year HIPAA compliance logs (`TM-13` High → Low), enforces fail-closed Break-Glass accountability (`TM-08`), mitigates ePHI log leakage (`TM-04`), and stays within `~$8–$14/month` for S3 WORM + SNS alerting.
- **Trade-Offs:** S3 Object Lock Compliance Mode is irreversible—misconfigured test data written to the production audit bucket cannot be deleted for 6 years; therefore, strict CI/CD environment isolation (separate staging/prod buckets) and pre-write schema validation are mandatory.

---

## ADR-05: High Availability & Cost-Capped Resilience (Single-Region Multi-AZ Serverless/PaaS + 3-Tier Graceful Degradation + WAF/Concurrency Caps)

- **Status:** Accepted
- **Conflict Resolved:** `CR-02` (High Availability vs. Low Cloud Budget — `~$250–$400/month` at 500 Consultations/Month)
- **Mapped IDs:** `REQ-13`, `REQ-14` | `TM-03`, `TM-05`, `TM-10`, `TM-15`, `TM-18` (`RISK-03`, `RISK-05`, `RISK-10`, `RISK-15`, `RISK-18`) | `SDP-02`, `SDP-07`

### Context
Small and mid-sized telehealth clinics (~500 consultations/month) require reliable clinical availability (HIPAA Contingency Plan 45 CFR §164.308(a)(7)) against single-AZ outages (`TM-15`), appointment load spikes (`TM-10`), video plane/bandwidth drops (`TM-18`), and volumetric DDoS / serverless "denial-of-wallet" attacks (`TM-03`), yet cannot fund enterprise multi-region active-active cloud topologies (`$1,450–$2,200/month`).

### Decision
Deploy a **Single-Region Multi-AZ Serverless/PaaS Architecture** (~**$316/month** itemized baseline in Section 4.2.2) governed by **3-Tier Graceful Degradation** and **Edge/Concurrency Budget Guardrails**:
1. **Multi-AZ Resilience without Idle Overhead:** Stateless clinical services (`P3`–`P6`) run on Multi-AZ AWS Lambda / ECS Fargate (scale-to-zero/minimal idle), backed by **Amazon RDS PostgreSQL Multi-AZ (`db.t4g.medium`)** with synchronous cross-AZ standby (`<= 60s` automatic failover; `RTO <= 15 min`, `RPO <= 5 min`).
2. **3-Tier Clinical Graceful Degradation:**
   - **Tier 1 (`99.9%`):** EHR, Break-Glass (`P4`), and e-Prescriptions (`P5`) receive dedicated reserved Lambda concurrency and isolated RDS connection pools.
   - **Tier 2 (`99.5%`):** Appointment scheduling & notifications (`P3`) use independent concurrency limits and SQS DLQ retry buffering so scheduling bursts never starve Tier 1 (`TM-10`).
   - **Tier 3 (Best-Effort Video → `99.5%` Audio/PSTN):** Live HD video via pay-per-minute Amazon Chime SDK (`EXT-4`, `$0` idle cost) degrades automatically to audio-only WebRTC or a one-tap PSTN dial-in bridge on bandwidth or media-plane issues (`TM-18`).
3. **Edge DoS & Denial-of-Wallet Protection:** Amazon CloudFront + AWS WAF (OWASP CRS + IP/rate-based blocks), API Gateway burst/steady-state usage plans, strict Lambda concurrency ceilings, and automated AWS Budgets alarms at 75%/90% of the `$400/month` cap (`TM-03`).

### Rejected Alternatives

| Rejected Alternative | Concrete Reasoning for Rejection |
| :--- | :--- |
| **Alt 1: Multi-Region Active-Active Architecture (Aurora Global DB + Dual-Region WAF/NAT/ECS + Route 53 Active-Active)** | Violates **budget (`CR-02`)**—costs **$1,450–$2,200/month** (4.5×–7× budget overrun) and introduces active-active EHR write-conflict complexity (`SDP-07`) unwarranted for 500 consultations/month. |
| **Alt 2: Single-AZ EC2 Monolith + Self-Hosted Open-Source Jitsi/Janus Video Server** | Violates **clinical availability (`CR-02`, `TM-15`)**—a single AZ failure causes complete EHR and Break-Glass outage with manual snapshot restore (`RTO > 60 min`, breaching Tier 1 `99.9%` SLA). Also increases patching/security burden for 24/7 idle video VMs compared to pay-per-minute HIPAA BAA Chime SDK (`$40/month`). |

### Consequences & Trade-Offs
- **Positive:** Mitigates volumetric and budget-exhaustion DoS (`TM-03` Critical → Low), isolates Tier 1 EHR from scheduling/video failures (`TM-10`, `TM-18` → Low), survives any single AZ failure automatically, and operates comfortably at **`~$316/month`** inside the `$250–$400/month` budget envelope.
- **Trade-Offs:** Single-AZ failure (`RISK-15`) is reduced to Residual **Low** (`1×4=4`) via automatic Multi-AZ failover; a rare **full-AWS-region catastrophic outage** is explicitly accepted separately as an architectural trade-off under `CR-02`, with an *optional* asynchronous cross-region cold backup copy (`~$2/month` incremental storage, bringing spend to `~$318/month` only if enabled) above the `$316/month` core baseline for disaster recovery if a regional outage ever exceeds clinical tolerance.
