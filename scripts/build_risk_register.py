#!/usr/bin/env python3
"""
Generate the formatted Excel Risk Register (risk-register/risk_register.xlsx)
and CSV mirror (risk-register/risk_register.csv) with 100% parity to
threat-model/telehealth_threat_model.json (TM-01..TM-20 <-> RISK-01..RISK-20).
"""

import csv
import json
from pathlib import Path

from openpyxl import Workbook
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

ROOT = Path(__file__).resolve().parent.parent
THREAT_MODEL_PATH = ROOT / "threat-model" / "telehealth_threat_model.json"
OUT_XLSX = ROOT / "risk-register" / "risk_register.xlsx"
OUT_CSV = ROOT / "risk-register" / "risk_register.csv"


def sanitize_csv_cell(value):
    """Neutralize CSV formula injection (OWASP CSV Injection defense)."""
    if isinstance(value, str):
        stripped = value.lstrip()
        if stripped and stripped[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + value
    return value


def _safe_repo_path(path: Path) -> Path:
    resolved = path.resolve()
    if not resolved.is_relative_to(ROOT):
        raise ValueError(f"Refusing path outside repository root: {path.name}")
    return resolved


def rating_from_score(score: int) -> str:
    if score >= 16:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


# Deterministic 1-to-1 mapping of TM-01..TM-20 -> RISK-01..RISK-20
# Availability/DoS risks (RISK-03, RISK-10, RISK-15, RISK-18) map strictly to ADR-05.
RISK_ROWS = [
    {
        "Risk_ID": "RISK-01",
        "Threat_ID": "TM-01",
        "Trust_Boundary": "TB-01",
        "STRIDE_Category": "Spoofing",
        "Asset_Affected": "P2 / Identity & Auth Service (Patient Accounts, EXT-1)",
        "Threat_Summary": "Elderly patient account takeover via credential stuffing or recovery OTP phishing (MUC-01, CR-03).",
        "Inherent_Likelihood": 4,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-01, REQ-03, REQ-13",
        "Mitigating_ADRs": "ADR-01",
        "Control_Description": "NIST AAL2 synced passkeys/biometrics eliminate passwords for routine logins; fallback recovery enforces <=5 attempts/15 min rate limit, progressive lockout, and 15-min JWT TTL.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 3,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "IAM & Platform Security Lead",
    },
    {
        "Risk_ID": "RISK-02",
        "Threat_ID": "TM-02",
        "Trust_Boundary": "TB-01",
        "STRIDE_Category": "Spoofing",
        "Asset_Affected": "P2 / Identity & Auth Service (Clinician Accounts, EXT-2)",
        "Threat_Summary": "Clinician portal account takeover via AiTM phishing proxy or stolen session token (MUC-02, CR-03).",
        "Inherent_Likelihood": 4,
        "Inherent_Impact": 5,
        "Mitigating_REQs": "REQ-02, REQ-03, REQ-07",
        "Mitigating_ADRs": "ADR-01, ADR-03",
        "Control_Description": "Enforce phishing-resistant NIST AAL3 hardware FIDO2/WebAuthn authenticators with origin binding, TLS 1.3 + HSTS, 15-min JWTs, and immediate server-side revocation.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 4,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "IAM & Platform Security Lead",
    },
    {
        "Risk_ID": "RISK-03",
        "Threat_ID": "TM-03",
        "Trust_Boundary": "TB-01",
        "STRIDE_Category": "Denial of service",
        "Asset_Affected": "P1 / CloudFront, WAF & API Gateway",
        "Threat_Summary": "Volumetric/app-layer DoS and serverless budget exhaustion ('denial-of-wallet') above $250-$400/mo cap (MUC-09, CR-02).",
        "Inherent_Likelihood": 4,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-13, REQ-14",
        "Mitigating_ADRs": "ADR-05",
        "Control_Description": "CloudFront + AWS WAF rate/IP-reputation rules, API Gateway burst/steady-state usage plans, Lambda concurrency caps, billing alarms, and 3-tier graceful degradation.",
        "Residual_Likelihood": 2,
        "Residual_Impact": 2,
        "Treatment_Strategy": "Mitigate & Monitor",
        "Risk_Owner": "Cloud Infrastructure & SRE Lead",
    },
    {
        "Risk_ID": "RISK-04",
        "Threat_ID": "TM-04",
        "Trust_Boundary": "TB-01",
        "STRIDE_Category": "Information disclosure",
        "Asset_Affected": "F10 / Outbound Push & SMS Notifications",
        "Threat_Summary": "ePHI leakage via push/SMS appointment notifications or mobile lock-screen previews (MUC-10).",
        "Inherent_Likelihood": 4,
        "Inherent_Impact": 3,
        "Mitigating_REQs": "REQ-16, REQ-07",
        "Mitigating_ADRs": "ADR-03, ADR-04",
        "Control_Description": "Enforce strictly generic zero-ePHI notification templates, disable mobile OS screenshot capture and plaintext local caching on ePHI screens, and require TLS 1.3 in-app retrieval.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 2,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Clinical Security & Privacy Officer",
    },
    {
        "Risk_ID": "RISK-05",
        "Threat_ID": "TM-05",
        "Trust_Boundary": "TB-01",
        "STRIDE_Category": "Tampering",
        "Asset_Affected": "P1 / Public REST API Endpoints",
        "Threat_Summary": "API parameter tampering, mass assignment, and injection attacks at Cloud Edge (MUC-07).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-12, REQ-13",
        "Mitigating_ADRs": "ADR-02, ADR-05",
        "Control_Description": "Strict OpenAPI/JSON Schema allowlist validation at API Gateway (additionalProperties: false), AWS WAF OWASP SQLi/XSS rule sets, strict CSP headers, and parameterized SQL.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 3,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Cryptography & EHR Engineering Lead",
    },
    {
        "Risk_ID": "RISK-06",
        "Threat_ID": "TM-06",
        "Trust_Boundary": "TB-02",
        "STRIDE_Category": "Elevation of privilege",
        "Asset_Affected": "P4 / EHR & Break-Glass Service",
        "Threat_Summary": "Cross-patient EHR snooping via Broken Object Level Authorization (BOLA / IDOR) (MUC-03, CR-01).",
        "Inherent_Likelihood": 4,
        "Inherent_Impact": 5,
        "Mitigating_REQs": "REQ-04, REQ-06, REQ-11",
        "Mitigating_ADRs": "ADR-02, ADR-04",
        "Control_Description": "Default-deny server-side RBAC + ABAC verification of record ownership or active care-team assignment in DS1; >=5 HTTP 403s in 5 min trigger <60s Privacy Officer alert and WORM log.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 4,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Clinical Security & Privacy Officer",
    },
    {
        "Risk_ID": "RISK-07",
        "Threat_ID": "TM-07",
        "Trust_Boundary": "TB-02",
        "STRIDE_Category": "Elevation of privilege",
        "Asset_Affected": "P4 / EHR & Break-Glass Override Service",
        "Threat_Summary": "Abuse of emergency Break-Glass override by malicious clinician for non-emergency VIP/family lookup (MUC-04, CR-01).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 5,
        "Mitigating_REQs": "REQ-05, REQ-06, REQ-11",
        "Mitigating_ADRs": "ADR-02, ADR-04",
        "Control_Description": "Mandatory structured reason code + fresh NIST AAL3 hardware MFA step-up + fail-closed synchronous S3 WORM write + <60s Privacy Officer alert + 30-min single-patient read-only JWT.",
        "Residual_Likelihood": 2,
        "Residual_Impact": 3,
        "Treatment_Strategy": "Mitigate & Monitor",
        "Risk_Owner": "Clinical Security & Privacy Officer",
    },
    {
        "Risk_ID": "RISK-08",
        "Threat_ID": "TM-08",
        "Trust_Boundary": "TB-02",
        "STRIDE_Category": "Repudiation",
        "Asset_Affected": "P4 / EHR & Break-Glass Override Service (via F9 -> P2)",
        "Threat_Summary": "Clinician denying emergency Break-Glass invocation or exploiting audit-bypass race condition (MUC-04, CR-01).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-05, REQ-11",
        "Mitigating_ADRs": "ADR-02, ADR-04",
        "Control_Description": "Strict fail-closed execution gate blocks F9 JWT minting until DS3 synchronous PutObject returns HTTP 200 + Compliance Lock ETag; JWT embeds audit_etag and hardware FIDO2 attestation.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 2,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Clinical Security & Privacy Officer",
    },
    {
        "Risk_ID": "RISK-09",
        "Threat_ID": "TM-09",
        "Trust_Boundary": "TB-02",
        "STRIDE_Category": "Tampering",
        "Asset_Affected": "P5 / e-Prescription Service (Clark-Wilson TP)",
        "Threat_Summary": "Unauthorized forgery or role bypass in controlled-substance e-Prescription issuance (MUC-06).",
        "Inherent_Likelihood": 2,
        "Inherent_Impact": 5,
        "Mitigating_REQs": "REQ-02, REQ-05, REQ-10, REQ-12",
        "Mitigating_ADRs": "ADR-01, ADR-02, ADR-03",
        "Control_Description": "Break-Glass tokens are strictly read-only; P5 Clark-Wilson TP enforces verified AAL3 clinician NPI/DEA claims and schema allowlist before invoking KMS ECDSA P-256 signing.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 4,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Cryptography & EHR Engineering Lead",
    },
    {
        "Risk_ID": "RISK-10",
        "Threat_ID": "TM-10",
        "Trust_Boundary": "TB-02",
        "STRIDE_Category": "Denial of service",
        "Asset_Affected": "P3 / Appointment & Notification Service",
        "Threat_Summary": "Appointment traffic spike or queue starvation cascading into Tier 1 EHR availability (MUC-09, CR-02).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 3,
        "Mitigating_REQs": "REQ-13, REQ-14",
        "Mitigating_ADRs": "ADR-05",
        "Control_Description": "Isolate Tier 2 scheduling concurrency via dedicated Lambda reserved pools and SQS DLQ buffering so Tier 1 EHR (P4) and e-Rx (P5) retain guaranteed capacity and RDS connection pools.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 2,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Cloud Infrastructure & SRE Lead",
    },
    {
        "Risk_ID": "RISK-11",
        "Threat_ID": "TM-11",
        "Trust_Boundary": "TB-03",
        "STRIDE_Category": "Information disclosure",
        "Asset_Affected": "DS1 / RDS PostgreSQL Multi-AZ (ePHI)",
        "Threat_Summary": "Bulk ePHI exfiltration (>=500 records) via RDS snapshot abuse or SQL injection (MUC-07, MUC-08).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 5,
        "Mitigating_REQs": "REQ-09, REQ-12, REQ-15",
        "Mitigating_ADRs": "ADR-02, ADR-03",
        "Control_Description": "Isolated subnet (zero Internet route), 100% parameterized SQL, KMS CMK AES-256 encryption on DB & snapshots, KMS policy ExplicitDeny IT Admin kms:Decrypt, 30-day Secrets Manager rotation.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 4,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Cryptography & EHR Engineering Lead",
    },
    {
        "Risk_ID": "RISK-12",
        "Threat_ID": "TM-12",
        "Trust_Boundary": "TB-03",
        "STRIDE_Category": "Tampering",
        "Asset_Affected": "DS2 / S3 ePHI Attachments Bucket",
        "Threat_Summary": "Malicious polyglot PDF or malware attachment upload enabling Stored XSS or endpoint compromise (MUC-07).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-09, REQ-12",
        "Mitigating_ADRs": "ADR-02, ADR-03",
        "Control_Description": "Strict MIME/magic-byte inspection, pre-persistence malware scanning, KMS CMK encryption, Block Public Access, strict CSP, and forced Content-Disposition: attachment headers.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 3,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Cryptography & EHR Engineering Lead",
    },
    {
        "Risk_ID": "RISK-13",
        "Threat_ID": "TM-13",
        "Trust_Boundary": "TB-03",
        "STRIDE_Category": "Repudiation",
        "Asset_Affected": "DS3 / S3 Object Lock Audit Vault (WORM)",
        "Threat_Summary": "Rogue IT administrator deleting or altering 6-year HIPAA audit logs to conceal breach (MUC-08).",
        "Inherent_Likelihood": 2,
        "Inherent_Impact": 5,
        "Mitigating_REQs": "REQ-06, REQ-11, REQ-15",
        "Mitigating_ADRs": "ADR-04",
        "Control_Description": "S3 Object Lock in Compliance Mode (non-deletable even by AWS root for 6 years), SHA-256 hash chaining, IAM segregation of duties, and GuardDuty tamper alerting.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 2,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Clinical Security & Privacy Officer",
    },
    {
        "Risk_ID": "RISK-14",
        "Threat_ID": "TM-14",
        "Trust_Boundary": "TB-03",
        "STRIDE_Category": "Elevation of privilege",
        "Asset_Affected": "DS4 / AWS KMS & Secrets Manager",
        "Threat_Summary": "Over-privileged microservice IAM role or static credential leak enabling cross-service KMS key misuse (MUC-08).",
        "Inherent_Likelihood": 2,
        "Inherent_Impact": 5,
        "Mitigating_REQs": "REQ-09, REQ-15",
        "Mitigating_ADRs": "ADR-02, ADR-03",
        "Control_Description": "Single-purpose least-privilege IAM roles per microservice, KMS key policies scoping ECDSA signing strictly to P5 and ePHI decrypt to P4 (ExplicitDeny IT Admins), zero hardcoded secrets, 30-day rotation.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 4,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "IAM & Platform Security Lead",
    },
    {
        "Risk_ID": "RISK-15",
        "Threat_ID": "TM-15",
        "Trust_Boundary": "TB-03",
        "STRIDE_Category": "Denial of service",
        "Asset_Affected": "F13 / Tier 1 EHR Data Path (P4 -> DS1)",
        "Threat_Summary": "Single Availability Zone outage disrupting Tier 1 EHR & Break-Glass access (MUC-09, CR-02).",
        "Inherent_Likelihood": 2,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-14",
        "Mitigating_ADRs": "ADR-05",
        "Control_Description": "Single-Region Multi-AZ RDS PostgreSQL synchronous standby (<=60s automatic failover) and Multi-AZ serverless compute achieve 99.9% Tier 1 SLA (RTO <=15m, RPO <=5m) within the $250-$400/mo budget (~$316/mo baseline, 1x NAT Gateway); rare full-region AWS outage is accepted separately under CR-02 with optional cold cross-region snapshots (~$2/mo extra, ~$318/mo only if enabled).",
        "Residual_Likelihood": 1,
        "Residual_Impact": 4,
        "Treatment_Strategy": "Mitigate & Accept (CR-02)",
        "Risk_Owner": "Cloud Infrastructure & SRE Lead",
    },
    {
        "Risk_ID": "RISK-16",
        "Threat_ID": "TM-16",
        "Trust_Boundary": "TB-04",
        "STRIDE_Category": "Spoofing",
        "Asset_Affected": "P6 / Video Session Broker Service (EXT-4)",
        "Threat_Summary": "Unauthorized third-party video consultation hijacking via join-token replay or meeting ID guessing (MUC-05).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-08, REQ-03",
        "Mitigating_ADRs": "ADR-01, ADR-02",
        "Control_Description": "Ephemeral Chime room IDs, single-session attendee join tokens cryptographically bound to appointment_id and authenticated JWT sub, and immediate server-side room teardown on consult end.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 3,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Telehealth Media Engineering Lead",
    },
    {
        "Risk_ID": "RISK-17",
        "Threat_ID": "TM-17",
        "Trust_Boundary": "TB-04",
        "STRIDE_Category": "Information disclosure",
        "Asset_Affected": "F20 / Live Consultation Media Stream",
        "Threat_Summary": "Network eavesdropping or unconsented cloud recording of live patient-doctor video consultations (MUC-05, MUC-10).",
        "Inherent_Likelihood": 2,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-07, REQ-08, REQ-16",
        "Mitigating_ADRs": "ADR-03, ADR-04",
        "Control_Description": "DTLS-SRTP (AES-256) encrypted media and TLS 1.3 signaling on HIPAA BAA-covered Amazon Chime SDK with server-side recording explicitly disabled by default.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 3,
        "Treatment_Strategy": "Mitigate & Transfer (BAA)",
        "Risk_Owner": "Telehealth Media Engineering Lead",
    },
    {
        "Risk_ID": "RISK-18",
        "Threat_ID": "TM-18",
        "Trust_Boundary": "TB-04",
        "STRIDE_Category": "Denial of service",
        "Asset_Affected": "EXT-4 / Amazon Chime SDK Media Plane",
        "Threat_Summary": "Video media plane outage or elderly patient low-bandwidth drop interrupting live consultation (MUC-09, CR-02).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 2,
        "Mitigating_REQs": "REQ-14",
        "Mitigating_ADRs": "ADR-05",
        "Control_Description": "Tier-3 Graceful Degradation automatically downgrades HD video to audio-only WebRTC or issues a one-tap PSTN dial-in bridge while keeping Tier 1 EHR and e-Rx uninterrupted.",
        "Residual_Likelihood": 2,
        "Residual_Impact": 1,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "Cloud Infrastructure & SRE Lead",
    },
    {
        "Risk_ID": "RISK-19",
        "Threat_ID": "TM-19",
        "Trust_Boundary": "TB-05",
        "STRIDE_Category": "Tampering",
        "Asset_Affected": "F22 / Pharmacy e-Prescription Payload (P5 -> EXT-5)",
        "Threat_Summary": "In-transit e-Prescription dosage tampering or duplicate replay dispensing across pharmacies (MUC-06).",
        "Inherent_Likelihood": 3,
        "Inherent_Impact": 5,
        "Mitigating_REQs": "REQ-10, REQ-07",
        "Mitigating_ADRs": "ADR-03, ADR-04",
        "Control_Description": "Clark-Wilson KMS ECDSA P-256 digital signature over canonical payload + monotonic UUID/nonce verified by pharmacy; strict single-transition state lock (DRAFT->SIGNED->DISPENSED) rejects replays (HTTP 409).",
        "Residual_Likelihood": 1,
        "Residual_Impact": 4,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "External Integrations & Pharmacy Lead",
    },
    {
        "Risk_ID": "RISK-20",
        "Threat_ID": "TM-20",
        "Trust_Boundary": "TB-05",
        "STRIDE_Category": "Spoofing",
        "Asset_Affected": "EXT-5 / External Pharmacy API Partner",
        "Threat_Summary": "Rogue pharmacy endpoint impersonation harvesting patient prescriptions and medication ePHI (MUC-06).",
        "Inherent_Likelihood": 2,
        "Inherent_Impact": 4,
        "Mitigating_REQs": "REQ-07, REQ-10, REQ-15",
        "Mitigating_ADRs": "ADR-03, ADR-04",
        "Control_Description": "Strict Mutual TLS (TLS 1.3) with pinned partner CA/server certificate validation, auto-rotated client certs from DS4, and verifiable dispensing ACKs logged to DS3 WORM.",
        "Residual_Likelihood": 1,
        "Residual_Impact": 3,
        "Treatment_Strategy": "Mitigate",
        "Risk_Owner": "External Integrations & Pharmacy Lead",
    },
]


def verify_threat_dragon_parity() -> None:
    """Assert 100% parity between RISK_ROWS and threat-model/telehealth_threat_model.json."""
    td = json.loads(THREAT_MODEL_PATH.read_text(encoding="utf-8"))
    td_threats = {}
    for cell in td["detail"]["diagrams"][0]["cells"]:
        for t in cell.get("data", {}).get("threats", []):
            td_threats[t["id"]] = t

    assert len(td_threats) == 20, f"Expected 20 threats in Threat Dragon, got {len(td_threats)}"
    assert len(RISK_ROWS) == 20, f"Expected 20 risk rows, got {len(RISK_ROWS)}"

    for row in RISK_ROWS:
        tid = row["Threat_ID"]
        assert tid in td_threats, f"Missing {tid} in Threat Dragon"
        t = td_threats[tid]
        inh_score = row["Inherent_Likelihood"] * row["Inherent_Impact"]
        inh_rating = rating_from_score(inh_score)
        expected_score_str = f"{row['Inherent_Likelihood']}x{row['Inherent_Impact']}={inh_score}"
        assert t["severity"] == inh_rating, (
            f"Severity mismatch on {tid}: Threat Dragon={t['severity']} vs Risk Register={inh_rating}"
        )
        assert t["score"] == expected_score_str, (
            f"Score mismatch on {tid}: Threat Dragon={t['score']} vs Risk Register={expected_score_str}"
        )
        assert t["type"] == row["STRIDE_Category"], (
            f"STRIDE mismatch on {tid}: Threat Dragon={t['type']} vs Risk Register={row['STRIDE_Category']}"
        )
        if row["STRIDE_Category"] == "Denial of service":
            assert row["Mitigating_ADRs"] == "ADR-05", (
                f"DoS risk {row['Risk_ID']} must map strictly to ADR-05, got {row['Mitigating_ADRs']}"
            )


def build_styles():
    thin = Side(border_style="thin", color="CBD5E1")
    med = Side(border_style="medium", color="1E293B")
    return {
        "border_thin": Border(left=thin, right=thin, top=thin, bottom=thin),
        "border_med": Border(left=med, right=med, top=med, bottom=med),
        "title_fill": PatternFill("solid", fgColor="0F172A"),
        "title_font": Font(name="Calibri", size=14, bold=True, color="FFFFFF"),
        "hdr_fill": PatternFill("solid", fgColor="1E3A8A"),
        "hdr_font": Font(name="Calibri", size=11, bold=True, color="FFFFFF"),
        "subhdr_fill": PatternFill("solid", fgColor="E2E8F0"),
        "subhdr_font": Font(name="Calibri", size=11, bold=True, color="0F172A"),
        "body_font": Font(name="Calibri", size=10, color="0F172A"),
        "bold_font": Font(name="Calibri", size=10, bold=True, color="0F172A"),
        "crit_fill": PatternFill("solid", fgColor="FECACA"),
        "crit_font": Font(name="Calibri", size=10, bold=True, color="991B1B"),
        "high_fill": PatternFill("solid", fgColor="FED7AA"),
        "high_font": Font(name="Calibri", size=10, bold=True, color="9A3412"),
        "med_fill": PatternFill("solid", fgColor="FEF08A"),
        "med_font": Font(name="Calibri", size=10, bold=True, color="854D0E"),
        "low_fill": PatternFill("solid", fgColor="BBF7D0"),
        "low_font": Font(name="Calibri", size=10, bold=True, color="166534"),
        "zebra_fill": PatternFill("solid", fgColor="F8FAFC"),
    }


def build_scoring_rubric_tab(wb: Workbook, st: dict) -> None:
    ws = wb.active
    ws.title = "Scoring_Rubric"
    ws.views.sheetView[0].showGridLines = True

    ws.merge_cells("A1:E1")
    ws["A1"] = "Cloud-Hosted Telehealth Platform — Clinical & HIPAA Risk Scoring Rubric"
    ws["A1"].fill = st["title_fill"]
    ws["A1"].font = st["title_font"]
    ws["A1"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 30

    # Likelihood Scale (Rows 3-9)
    ws.merge_cells("A3:E3")
    ws["A3"] = "1. Likelihood Scale (1–5)"
    ws["A3"].fill = st["subhdr_fill"]
    ws["A3"].font = st["subhdr_font"]
    ws.row_dimensions[3].height = 22

    l_headers = ["Score", "Level", "Operational Frequency", "Threat Actor Capability & Exposure", "Clinical Telehealth Example"]
    for idx, text in enumerate(l_headers, 1):
        c = ws.cell(row=4, column=idx, value=text)
        c.fill = st["hdr_fill"]
        c.font = st["hdr_font"]
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        c.border = st["border_thin"]
    ws.row_dimensions[4].height = 24

    l_rows = [
        (1, "Rare", "< 1 time in 5 years (< 5% / yr)", "Requires multi-layer control bypass, HSM compromise, or catastrophic cloud region loss", "Breaking S3 Object Lock Compliance Mode or AES-256 KMS CMK"),
        (2, "Unlikely", "Once every 2–5 years (5–20% / yr)", "Requires insider collusion, mTLS cert compromise, or single-AZ hardware failure", "Rogue IT admin attempting audit deletion or single AZ RDS outage"),
        (3, "Possible", "Once per year (20–50% / yr)", "Opportunistic attack or authenticated insider misuse without strong step-up controls", "Clinician Break-Glass curiosity lookup or low-bandwidth video drop"),
        (4, "Likely", "Multiple times per year (50–85% / yr)", "Automated internet-facing exploitation, credential stuffing, phishing, or volumetric bots", "Automated botnet DoS, AiTM clinician phishing, or elderly OTP social engineering"),
        (5, "Almost Certain", "Monthly / Continuous (> 85% / yr)", "Trivial unauthenticated exploitation against exposed misconfigured endpoints", "Unauthenticated public S3 bucket or password-only portal under constant scan"),
    ]
    for r_offset, vals in enumerate(l_rows, 5):
        for c_idx, val in enumerate(vals, 1):
            c = ws.cell(row=r_offset, column=c_idx, value=val)
            c.font = st["bold_font"] if c_idx <= 2 else st["body_font"]
            c.alignment = Alignment(horizontal="center" if c_idx <= 2 else "left", vertical="center", wrap_text=True)
            c.border = st["border_thin"]
        ws.row_dimensions[r_offset].height = 28

    # Impact Scale (Rows 11-17)
    ws.merge_cells("A11:E11")
    ws["A11"] = "2. Clinical & HIPAA Impact Scale (1–5)"
    ws["A11"].fill = st["subhdr_fill"]
    ws["A11"].font = st["subhdr_font"]
    ws.row_dimensions[11].height = 22

    i_headers = ["Score", "Level", "Patient Safety & Clinical Care", "HIPAA ePHI & Regulatory Exposure", "Financial / Operational Consequence"]
    for idx, text in enumerate(i_headers, 1):
        c = ws.cell(row=12, column=idx, value=text)
        c.fill = st["hdr_fill"]
        c.font = st["hdr_font"]
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        c.border = st["border_thin"]
    ws.row_dimensions[12].height = 24

    i_rows = [
        (1, "Negligible", "No clinical delay; seamless audio/PSTN fallback preserves consultation", "Zero ePHI exposure; no HIPAA notification required", "Negligible (< $1,000); within $250–$400/mo budget"),
        (2, "Minor", "Minor scheduling or notification delay (< 1 hr); Tier 1 EHR unaffected", "Non-sensitive metadata only; zero clinical diagnosis/Rx disclosure", "Minor operational overhead ($1,000–$10,000)"),
        (3, "Moderate", "Single-patient care friction or brief Tier 2/3 degradation", "Single-patient ePHI exposure (< 10 records); localized HIPAA breach report", "Moderate remediation & audit cost ($10,000–$50,000)"),
        (4, "Major", "Delayed emergency triage, multi-patient EHR/video outage, or session hijack", "Multi-patient ePHI breach (10–499 records) or significant HIPAA violation", "Major OCR investigation, budget overrun, or contract loss ($50,000–$250,000)"),
        (5, "Catastrophic", "Direct patient harm, life-threatening care denial, or forged Schedule II Rx", "Mass ePHI breach (>= 500 records — mandatory public HHS/OCR & media notice)", "Severe HIPAA civil penalties (> $250,000–$2M+) and clinic license risk"),
    ]
    for r_offset, vals in enumerate(i_rows, 13):
        for c_idx, val in enumerate(vals, 1):
            c = ws.cell(row=r_offset, column=c_idx, value=val)
            c.font = st["bold_font"] if c_idx <= 2 else st["body_font"]
            c.alignment = Alignment(horizontal="center" if c_idx <= 2 else "left", vertical="center", wrap_text=True)
            c.border = st["border_thin"]
        ws.row_dimensions[r_offset].height = 30

    # Risk Rating Thresholds (Rows 19-24)
    ws.merge_cells("A19:E19")
    ws["A19"] = "3. Risk Rating Thresholds (Score = Likelihood x Impact) — 100% Parity with Threat Dragon v2 & Architecture Doc"
    ws["A19"].fill = st["subhdr_fill"]
    ws["A19"].font = st["subhdr_font"]
    ws.row_dimensions[19].height = 22

    t_headers = ["Rating", "Score Range", "Color Code", "Mandatory Governance Action", "Target Residual State"]
    for idx, text in enumerate(t_headers, 1):
        c = ws.cell(row=20, column=idx, value=text)
        c.fill = st["hdr_fill"]
        c.font = st["hdr_font"]
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        c.border = st["border_thin"]
    ws.row_dimensions[20].height = 24

    t_rows = [
        ("Critical", "16 – 25", "Red", "Release blocker: Mandatory preventive architectural controls before go-live", "Must reduce to Low/Medium (0 Critical residual)"),
        ("High", "10 – 15", "Orange", "Mandatory preventive + detective controls with automated alerting & ADR sign-off", "Must reduce to Low/Medium (0 High residual)"),
        ("Medium", "5 – 9", "Yellow", "Targeted mitigation, continuous monitoring, or formal risk acceptance with trade-off ADR", "Acceptable with documented monitoring / ADR"),
        ("Low", "1 – 4", "Green", "Standard baseline hygiene; periodic HIPAA audit verification", "Target baseline state"),
    ]
    fills = [st["crit_fill"], st["high_fill"], st["med_fill"], st["low_fill"]]
    fonts = [st["crit_font"], st["high_font"], st["med_font"], st["low_font"]]
    for idx, vals in enumerate(t_rows):
        row_num = 21 + idx
        for c_idx, val in enumerate(vals, 1):
            c = ws.cell(row=row_num, column=c_idx, value=val)
            if c_idx in (1, 2, 3):
                c.fill = fills[idx]
                c.font = fonts[idx]
                c.alignment = Alignment(horizontal="center", vertical="center")
            else:
                c.font = st["body_font"]
                c.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
            c.border = st["border_thin"]
        ws.row_dimensions[row_num].height = 26

    widths = [14, 18, 34, 48, 46]
    for idx, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(idx)].width = w


def build_risk_register_tab(wb: Workbook, st: dict) -> None:
    ws = wb.create_sheet(title="Risk_Register")
    ws.views.sheetView[0].showGridLines = True
    ws.freeze_panes = "A2"

    headers = [
        "Risk_ID",
        "Threat_ID",
        "Trust_Boundary",
        "STRIDE_Category",
        "Asset_Affected",
        "Threat_Summary",
        "Inherent_Likelihood",
        "Inherent_Impact",
        "Inherent_Score",
        "Inherent_Rating",
        "Mitigating_REQs",
        "Mitigating_ADRs",
        "Control_Description",
        "Residual_Likelihood",
        "Residual_Impact",
        "Residual_Score",
        "Residual_Rating",
        "Treatment_Strategy",
        "Risk_Owner",
    ]

    for col_idx, h in enumerate(headers, 1):
        c = ws.cell(row=1, column=col_idx, value=h)
        c.fill = st["hdr_fill"]
        c.font = st["hdr_font"]
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        c.border = st["border_thin"]
    ws.row_dimensions[1].height = 30

    for idx, row in enumerate(RISK_ROWS, 2):
        values = [
            row["Risk_ID"],
            row["Threat_ID"],
            row["Trust_Boundary"],
            row["STRIDE_Category"],
            row["Asset_Affected"],
            row["Threat_Summary"],
            row["Inherent_Likelihood"],
            row["Inherent_Impact"],
            f"=G{idx}*H{idx}",
            f'=IF(I{idx}>=16,"Critical",IF(I{idx}>=10,"High",IF(I{idx}>=5,"Medium","Low")))',
            row["Mitigating_REQs"],
            row["Mitigating_ADRs"],
            row["Control_Description"],
            row["Residual_Likelihood"],
            row["Residual_Impact"],
            f"=N{idx}*O{idx}",
            f'=IF(P{idx}>=16,"Critical",IF(P{idx}>=10,"High",IF(P{idx}>=5,"Medium","Low")))',
            row["Treatment_Strategy"],
            row["Risk_Owner"],
        ]

        inh_rating = rating_from_score(row["Inherent_Likelihood"] * row["Inherent_Impact"])
        res_rating = rating_from_score(row["Residual_Likelihood"] * row["Residual_Impact"])

        for col_idx, val in enumerate(values, 1):
            c = ws.cell(row=idx, column=col_idx, value=val)
            c.border = st["border_thin"]
            if idx % 2 == 1 and col_idx not in (10, 17):
                c.fill = st["zebra_fill"]
            if col_idx in (1, 2, 3, 7, 8, 9, 10, 12, 14, 15, 16, 17, 18):
                c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            else:
                c.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
            c.font = st["bold_font"] if col_idx in (1, 2, 9, 16) else st["body_font"]

            # Static fallback fill matching conditional formatting for viewers that don't evaluate CF
            if col_idx == 10:
                c.fill, c.font = _rating_style(inh_rating, st)
            elif col_idx == 17:
                c.fill, c.font = _rating_style(res_rating, st)

        ws.row_dimensions[idx].height = 46

    # Conditional formatting rules on Inherent_Rating (J2:J21) and Residual_Rating (Q2:Q21)
    for col_range in ("J2:J21", "Q2:Q21"):
        for label, fill_key, font_key in [
            ('"Critical"', "crit_fill", "crit_font"),
            ('"High"', "high_fill", "high_font"),
            ('"Medium"', "med_fill", "med_font"),
            ('"Low"', "low_fill", "low_font"),
        ]:
            ws.conditional_formatting.add(
                col_range,
                CellIsRule(operator="equal", formula=[label], fill=st[fill_key], font=st[font_key]),
            )

    ws.auto_filter.ref = "A1:S21"

    col_widths = {
        1: 11,  # Risk_ID
        2: 11,  # Threat_ID
        3: 14,  # Trust_Boundary
        4: 22,  # STRIDE_Category
        5: 30,  # Asset_Affected
        6: 44,  # Threat_Summary
        7: 12,  # Inherent_Likelihood
        8: 12,  # Inherent_Impact
        9: 12,  # Inherent_Score
        10: 14, # Inherent_Rating
        11: 22, # Mitigating_REQs
        12: 16, # Mitigating_ADRs
        13: 52, # Control_Description
        14: 12, # Residual_Likelihood
        15: 12, # Residual_Impact
        16: 12, # Residual_Score
        17: 14, # Residual_Rating
        18: 22, # Treatment_Strategy
        19: 30, # Risk_Owner
    }
    for col_idx, width in col_widths.items():
        ws.column_dimensions[get_column_letter(col_idx)].width = width


def _rating_style(rating: str, st: dict):
    mapping = {
        "Critical": (st["crit_fill"], st["crit_font"]),
        "High": (st["high_fill"], st["high_font"]),
        "Medium": (st["med_fill"], st["med_font"]),
        "Low": (st["low_fill"], st["low_font"]),
    }
    return mapping[rating]


def build_heatmap_tab(wb: Workbook, st: dict) -> None:
    ws = wb.create_sheet(title="Risk_Heatmap")
    ws.views.sheetView[0].showGridLines = True

    ws.merge_cells("A1:O1")
    ws["A1"] = "Cloud-Hosted Telehealth Platform — Inherent vs. Residual 5x5 Risk Heatmaps (Live COUNTIFS)"
    ws["A1"].fill = st["title_fill"]
    ws["A1"].font = st["title_font"]
    ws["A1"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 30

    # Summary KPI table (Rows 3-8)
    ws.merge_cells("B3:G3")
    ws["B3"] = "Executive Risk Reduction Summary (Live COUNTIF Formulas)"
    ws["B3"].fill = st["subhdr_fill"]
    ws["B3"].font = st["subhdr_font"]
    ws["B3"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[3].height = 22

    sum_headers = ["Severity", "Score Range", "Inherent Count", "Residual Count", "Delta", "% Change"]
    for idx, h in enumerate(sum_headers, 2):
        c = ws.cell(row=4, column=idx, value=h)
        c.fill = st["hdr_fill"]
        c.font = st["hdr_font"]
        c.alignment = Alignment(horizontal="center", vertical="center")
        c.border = st["border_thin"]
    ws.row_dimensions[4].height = 22

    sev_rows = [
        ("Critical", "16 – 25", st["crit_fill"], st["crit_font"]),
        ("High", "10 – 15", st["high_fill"], st["high_font"]),
        ("Medium", "5 – 9", st["med_fill"], st["med_font"]),
        ("Low", "1 – 4", st["low_fill"], st["low_font"]),
    ]
    for offset, (sev, rng, fill, font) in enumerate(sev_rows):
        r = 5 + offset
        c_sev = ws.cell(row=r, column=2, value=sev)
        c_sev.fill, c_sev.font = fill, font
        c_rng = ws.cell(row=r, column=3, value=rng)
        c_rng.font = st["body_font"]
        c_inh = ws.cell(row=r, column=4, value=f'=COUNTIF(Risk_Register!$J$2:$J$21, B{r})')
        c_res = ws.cell(row=r, column=5, value=f'=COUNTIF(Risk_Register!$Q$2:$Q$21, B{r})')
        c_del = ws.cell(row=r, column=6, value=f"=E{r}-D{r}")
        c_pct = ws.cell(row=r, column=7, value=f'=IF(D{r}=0, IF(E{r}=0, "0%", "New"), TEXT((E{r}-D{r})/D{r}, "+0%;-0%;0%"))')
        for col_i, cell in enumerate((c_sev, c_rng, c_inh, c_res, c_del, c_pct), 2):
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = st["border_thin"]
            if col_i > 2:
                cell.font = st["bold_font"] if col_i in (4, 5) else st["body_font"]
        ws.row_dimensions[r].height = 22

    # Total Row (Row 9)
    ws.cell(row=9, column=2, value="Total Risks").font = st["bold_font"]
    ws.cell(row=9, column=3, value="1 – 25").font = st["bold_font"]
    ws.cell(row=9, column=4, value="=SUM(D5:D8)").font = st["bold_font"]
    ws.cell(row=9, column=5, value="=SUM(E5:E8)").font = st["bold_font"]
    ws.cell(row=9, column=6, value="=E9-D9").font = st["bold_font"]
    ws.cell(row=9, column=7, value="100% Parity").font = st["bold_font"]
    for col_i in range(2, 8):
        c = ws.cell(row=9, column=col_i)
        c.fill = st["subhdr_fill"]
        c.alignment = Alignment(horizontal="center", vertical="center")
        c.border = st["border_thin"]
    ws.row_dimensions[9].height = 24

    # Side-by-side 5x5 Heatmaps starting at Row 11
    # Left: Inherent Heatmap (Cols B..G), Right: Residual Heatmap (Cols J..O)
    ws.merge_cells("B11:G11")
    ws["B11"] = "INHERENT RISK HEATMAP (Before Architectural Controls)"
    ws["B11"].fill = st["hdr_fill"]
    ws["B11"].font = st["hdr_font"]
    ws["B11"].alignment = Alignment(horizontal="center", vertical="center")

    ws.merge_cells("J11:O11")
    ws["J11"] = "RESIDUAL RISK HEATMAP (After REQ-01..16 & ADR-01..05 Controls)"
    ws["J11"].fill = st["hdr_fill"]
    ws["J11"].font = st["hdr_font"]
    ws["J11"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[11].height = 26

    # Axis headers (Row 12): Likelihood \ Impact 1..5
    for start_col in (2, 10):
        corner = ws.cell(row=12, column=start_col, value="L \\ I")
        corner.fill = st["subhdr_fill"]
        corner.font = st["subhdr_font"]
        corner.alignment = Alignment(horizontal="center", vertical="center")
        corner.border = st["border_thin"]
        for imp in range(1, 6):
            hc = ws.cell(row=12, column=start_col + imp, value=imp)
            hc.fill = st["subhdr_fill"]
            hc.font = st["subhdr_font"]
            hc.alignment = Alignment(horizontal="center", vertical="center")
            hc.border = st["border_thin"]
    ws.row_dimensions[12].height = 24

    # Likelihood rows: 5 down to 1 (Rows 13..17)
    for row_offset, lik in enumerate([5, 4, 3, 2, 1]):
        r = 13 + row_offset
        ws.row_dimensions[r].height = 34

        # Left (Inherent)
        lbl_l = ws.cell(row=r, column=2, value=lik)
        lbl_l.fill = st["subhdr_fill"]
        lbl_l.font = st["subhdr_font"]
        lbl_l.alignment = Alignment(horizontal="center", vertical="center")
        lbl_l.border = st["border_thin"]

        # Right (Residual)
        lbl_r = ws.cell(row=r, column=10, value=lik)
        lbl_r.fill = st["subhdr_fill"]
        lbl_r.font = st["subhdr_font"]
        lbl_r.alignment = Alignment(horizontal="center", vertical="center")
        lbl_r.border = st["border_thin"]

        for imp in range(1, 6):
            score = lik * imp
            rat = rating_from_score(score)
            fill, font = _rating_style(rat, st)

            # Inherent cell
            col_l = 2 + imp
            col_l_letter = get_column_letter(col_l)
            cl = ws.cell(
                row=r,
                column=col_l,
                value=f"=COUNTIFS(Risk_Register!$G$2:$G$21, $B{r}, Risk_Register!$H$2:$H$21, {col_l_letter}$12)",
            )
            cl.fill, cl.font = fill, font
            cl.alignment = Alignment(horizontal="center", vertical="center")
            cl.border = st["border_thin"]

            # Residual cell
            col_r = 10 + imp
            col_r_letter = get_column_letter(col_r)
            cr = ws.cell(
                row=r,
                column=col_r,
                value=f"=COUNTIFS(Risk_Register!$N$2:$N$21, $J{r}, Risk_Register!$O$2:$O$21, {col_r_letter}$12)",
            )
            cr.fill, cr.font = fill, font
            cr.alignment = Alignment(horizontal="center", vertical="center")
            cr.border = st["border_thin"]

    # Footer totals row (Row 18)
    ws.cell(row=18, column=2, value="Total").font = st["bold_font"]
    ws.merge_cells("C18:G18")
    ws["C18"] = "=SUM(C13:G17)"
    ws["C18"].font = st["bold_font"]

    ws.cell(row=18, column=10, value="Total").font = st["bold_font"]
    ws.merge_cells("K18:O18")
    ws["K18"] = "=SUM(K13:O17)"
    ws["K18"].font = st["bold_font"]

    for col_i in list(range(2, 8)) + list(range(10, 16)):
        c = ws.cell(row=18, column=col_i)
        c.fill = st["subhdr_fill"]
        c.alignment = Alignment(horizontal="center", vertical="center")
        c.border = st["border_thin"]
    ws.row_dimensions[18].height = 24

    # Axis explanatory note (Row 20)
    ws.merge_cells("B20:O20")
    ws["B20"] = "Axes: Vertical (Rows 13–17) = Likelihood (5=Almost Certain down to 1=Rare)  |  Horizontal (Cols C–G / K–O) = Impact (1=Negligible up to 5=Catastrophic)  |  Matrix values computed live via =COUNTIFS(...)."
    ws["B20"].font = st["body_font"]
    ws["B20"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[20].height = 24

    widths = {
        1: 4, 2: 14, 3: 13, 4: 15, 5: 15, 6: 13, 7: 13,
        8: 5, 9: 5,
        10: 14, 11: 12, 12: 12, 13: 12, 14: 12, 15: 12,
    }
    for col_i, w in widths.items():
        ws.column_dimensions[get_column_letter(col_i)].width = w


def write_csv_mirror() -> None:
    headers = [
        "Risk_ID", "Threat_ID", "Trust_Boundary", "STRIDE_Category", "Asset_Affected",
        "Threat_Summary", "Inherent_Likelihood", "Inherent_Impact", "Inherent_Score",
        "Inherent_Rating", "Mitigating_REQs", "Mitigating_ADRs", "Control_Description",
        "Residual_Likelihood", "Residual_Impact", "Residual_Score", "Residual_Rating",
        "Treatment_Strategy", "Risk_Owner",
    ]
    out_csv = _safe_repo_path(OUT_CSV)
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([sanitize_csv_cell(h) for h in headers])
        for r in RISK_ROWS:
            inh_score = r["Inherent_Likelihood"] * r["Inherent_Impact"]
            res_score = r["Residual_Likelihood"] * r["Residual_Impact"]
            raw_row = [
                r["Risk_ID"], r["Threat_ID"], r["Trust_Boundary"], r["STRIDE_Category"],
                r["Asset_Affected"], r["Threat_Summary"], r["Inherent_Likelihood"],
                r["Inherent_Impact"], inh_score, rating_from_score(inh_score),
                r["Mitigating_REQs"], r["Mitigating_ADRs"], r["Control_Description"],
                r["Residual_Likelihood"], r["Residual_Impact"], res_score,
                rating_from_score(res_score), r["Treatment_Strategy"], r["Risk_Owner"],
            ]
            writer.writerow([sanitize_csv_cell(cell) for cell in raw_row])


def main() -> None:
    verify_threat_dragon_parity()
    wb = Workbook()
    wb.properties.creator = "CS256 Security Architecture Team"
    wb.properties.lastModifiedBy = ""
    wb.properties.title = "Cloud-Hosted Telehealth Platform — Quantified Risk Register"
    st = build_styles()
    build_scoring_rubric_tab(wb, st)
    build_risk_register_tab(wb, st)
    build_heatmap_tab(wb, st)

    out_xlsx = _safe_repo_path(OUT_XLSX)
    out_xlsx.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out_xlsx)
    write_csv_mirror()

    inh_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    res_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for r in RISK_ROWS:
        inh_counts[rating_from_score(r["Inherent_Likelihood"] * r["Inherent_Impact"])] += 1
        res_counts[rating_from_score(r["Residual_Likelihood"] * r["Residual_Impact"])] += 1

    print(f"Generated: {out_xlsx.relative_to(ROOT).as_posix()}")
    print(f"Generated: {OUT_CSV.resolve().relative_to(ROOT).as_posix()}")
    print(f"Threat Dragon Parity: PASS (20/20)")
    print(f"Inherent Counts: {inh_counts}")
    print(f"Residual Counts: {res_counts}")


if __name__ == "__main__":
    main()
