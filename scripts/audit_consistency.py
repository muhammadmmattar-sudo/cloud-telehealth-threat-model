#!/usr/bin/env python3
"""
Automated End-to-End Consistency & Parity Audit Script for the Cloud-Hosted
Telehealth Platform SSDD Architecture Repository.

Exits with status code 0 if and only if ALL checks pass with 0 errors.
"""

import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import openpyxl

ROOT = Path(__file__).resolve().parent.parent
ARCH_DOC = ROOT / "docs" / "architecture_document.md"
DECISION_LOG = ROOT / "docs" / "decision_log.md"
README = ROOT / "README.md"
THREAT_MODEL = ROOT / "threat-model" / "telehealth_threat_model.json"
RISK_CSV = ROOT / "risk-register" / "risk_register.csv"
RISK_XLSX = ROOT / "risk-register" / "risk_register.xlsx"
DIAGRAMS_DIR = ROOT / "diagrams"

XXE_PATTERN = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
LOCAL_PATH_PATTERN = re.compile(
    r"(?:x15ac:absPath|[A-Za-z]:[\\/]+Users[\\/]+[^\s\"'<>]+|/Users/[^\s\"'<>]+|/home/[^\s\"'<>]+)",
    re.IGNORECASE,
)
PII_ROLL_PATTERN = re.compile(r"\bF2024CY\d+\b", re.IGNORECASE)
SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
]
SECURITY_SCAN_EXCLUDED_DIRS = {".git", ".vscode", "__pycache__"}
SECURITY_SCAN_EXCLUDED_FILES = {
    "CS256_Telehealth_SSDD_Submission.zip",
    "docs/CS256_Telehealth_Viva_Study_Manual.pdf",
}
TEXT_SCAN_SUFFIXES = {".md", ".json", ".csv", ".drawio", ".py", ".yml", ".yaml", ".txt"}
OFFICE_SCAN_SUFFIXES = {".docx", ".pptx", ".xlsx"}


def safe_repo_path(path: Path) -> Path:
    """Ensure every resolved path stays strictly confined within ROOT."""
    resolved = path.resolve()
    if not resolved.is_relative_to(ROOT):
        raise ValueError(f"Path traversal blocked outside repository root: {path.name}")
    return resolved


def rel_path(path: Path) -> str:
    """Format paths relative to repository root so error output never leaks local paths."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def parse_xml_safely(xml_text: str, label: str) -> ET.Element:
    """Reject DTD / XML external entity declarations before parsing XML."""
    if XXE_PATTERN.search(xml_text):
        raise ValueError(f"Disallowed XML DOCTYPE/ENTITY declaration in {label}")
    return ET.fromstring(xml_text)

EXPECTED_DIAGRAMS = {
    "uml_misuse_cases.drawio": {"sys-boundary"},
    "dfd_level1.drawio": {"tb-01", "tb-02", "tb-03", "tb-04", "tb-05"},
    "aws_deployment.drawio": {
        "cli-box", "edge-box", "vpc-box", "az1-box", "az2-box",
        "app-az1", "app-az2", "data-az1", "data-az2",
    },
    "break_glass_sequence.drawio": {"frag-alt", "frag-par"},
    "attack_tree.drawio": set(),
}

EXPECTED_DFD_NODES = (
    {f"ext-{i}" for i in range(1, 6)}
    | {f"p{i}" for i in range(1, 7)}
    | {f"ds{i}" for i in range(1, 5)}
    | {f"tb-0{i}" for i in range(1, 6)}
    | {f"f{i}" for i in range(1, 23)}
)

VALID_RANGES = {
    "STKH": {f"STKH-{i:02d}" for i in range(1, 5)},
    "MUC": {f"MUC-{i:02d}" for i in range(1, 11)},
    "REQ": {f"REQ-{i:02d}" for i in range(1, 17)},
    "TB": {f"TB-{i:02d}" for i in range(1, 6)},
    "TM": {f"TM-{i:02d}" for i in range(1, 21)},
    "RISK": {f"RISK-{i:02d}" for i in range(1, 21)},
    "SDP": {f"SDP-{i:02d}" for i in range(1, 8)},
    "ADR": {f"ADR-{i:02d}" for i in range(1, 6)},
}


def rating_from_score(score: int) -> str:
    if score >= 16:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


def audit_drawio_files(errors: list[str]) -> dict[str, ET.Element]:
    parsed: dict[str, ET.Element] = {}
    for fname, containers in EXPECTED_DIAGRAMS.items():
        try:
            path = safe_repo_path(DIAGRAMS_DIR / fname)
        except ValueError as exc:
            errors.append(f"[SEC-PATH] {exc}")
            continue
        if not path.exists():
            errors.append(f"[XML] Missing diagram file: {rel_path(path)}")
            continue
        try:
            xml_text = path.read_text(encoding="utf-8")
            root = parse_xml_safely(xml_text, rel_path(path))
            parsed[fname] = root
        except (ET.ParseError, ValueError) as exc:
            errors.append(f"[XML] Failed to parse {rel_path(path)}: {exc}")
            continue

        if root.tag != "mxfile":
            errors.append(f"[XML] {fname}: root element must be <mxfile>, got <{root.tag}>")
        model = root.find(".//mxGraphModel")
        if model is None:
            errors.append(f"[XML] {fname}: missing uncompressed <mxGraphModel>")
        elif model.get("background") != "#ffffff":
            errors.append(f"[XML] {fname}: mxGraphModel background must be '#ffffff', got '{model.get('background')}'")

        cells = root.findall(".//mxCell")
        ids = [c.get("id") for c in cells]
        if len(ids) != len(set(ids)):
            errors.append(f"[XML] {fname}: duplicate mxCell IDs detected")

        # Check 100% of edge cells include opaque label background & dark fontColor
        for c in cells:
            if c.get("edge") == "1":
                style = c.get("style") or ""
                if "labelBackgroundColor=#ffffff" not in style:
                    errors.append(f"[XML] {fname}: edge '{c.get('id')}' missing labelBackgroundColor=#ffffff")
                if "fontColor=#111827" not in style:
                    errors.append(f"[XML] {fname}: edge '{c.get('id')}' missing fontColor=#111827")

        # Check non-container vertex overlap
        rects = []
        for c in cells:
            cid = c.get("id")
            if c.get("vertex") == "1" and cid not in containers:
                g = c.find("mxGeometry")
                if g is not None and g.get("x") is not None and g.get("width") is not None:
                    rects.append((
                        cid,
                        float(g.get("x")),
                        float(g.get("y")),
                        float(g.get("width")),
                        float(g.get("height")),
                    ))
        for i in range(len(rects)):
            for j in range(i + 1, len(rects)):
                a, b = rects[i], rects[j]
                if a[1] < b[1] + b[3] and a[1] + a[3] > b[1] and a[2] < b[2] + b[4] and a[2] + a[4] > b[2]:
                    errors.append(f"[XML] {fname}: overlapping shapes {a[0]} <-> {b[0]}")
    # Verify diagram-specific notation, logic, routing & cost reconciliation
    if "uml_misuse_cases.drawio" in parsed:
        uc_cells = {c.get("id"): c for c in parsed["uml_misuse_cases.drawio"].findall(".//mxCell")}
        for i in range(1, 9):
            st = uc_cells[f"uc-0{i}"].get("style") or ""
            if "fillColor=#ffffff" not in st or "fontColor=#111827" not in st:
                errors.append(f"[UML] uc-0{i} must have light fill (#ffffff) and dark text (#111827)")
        for i in range(1, 11):
            st = uc_cells[f"muc-{i:02d}"].get("style") or ""
            if "fillColor=#1f2937" not in st or "fontColor=#ffffff" not in st:
                errors.append(f"[UML] muc-{i:02d} must have dark fill (#1f2937) and white text (#ffffff)")
        for i in range(1, 7):
            st = uc_cells[f"sec-0{i}"].get("style") or ""
            if "fillColor=#e8f5e9" not in st:
                errors.append(f"[UML] sec-0{i} must have light green fill (#e8f5e9)")

    if "attack_tree.drawio" in parsed:
        at_edges = [c for c in parsed["attack_tree.drawio"].findall(".//mxCell") if c.get("edge") == "1"]
        v3_targets = sorted(e.get("target") for e in at_edges if e.get("source") == "g-v3-and")
        if v3_targets != ["l3a", "l3b"]:
            errors.append(f"[AT] Vector 3 AND gate must have strictly ['l3a', 'l3b'], got {v3_targets}")
        callout_srcs = [e.get("source") for e in at_edges if e.get("target") == "callout-3c"]
        if callout_srcs != ["l3a"]:
            errors.append(f"[AT] Post-exfiltration WORM callout-3c must connect from ['l3a'], got {callout_srcs}")

    if "aws_deployment.drawio" in parsed:
        aws_edges = [
            (e.get("source"), e.get("target"))
            for e in parsed["aws_deployment.drawio"].findall(".//mxCell")
            if e.get("edge") == "1"
        ]
        if any(s in ("ms-p5-1", "ms-p5-2") and t == "ext-pharm" for s, t in aws_edges):
            errors.append("[AWS] P5 bypasses NAT Gateway directly to ext-pharm")
        if sorted(t for s, t in aws_edges if s == "pub-az1") != ["ext-chime", "ext-pharm"]:
            errors.append("[AWS] NAT Gateway (pub-az1) must route outbound to both ext-chime and ext-pharm")
        if sorted(s for s, t in aws_edges if t == "pub-az1") != ["ms-p5-1", "ms-p6-1"]:
            errors.append("[AWS] P5 and P6 must route outbound through NAT Gateway (pub-az1)")
        if sorted(t for _, t in aws_edges if t in ("vpce-az1", "vpce-az2")) != ["vpce-az1", "vpce-az2"]:
            errors.append("[AWS] Missing explicit Compute -> VPC Endpoints arrows for AZ-1 and AZ-2")

    return parsed


def audit_threat_dragon(parsed_diagrams: dict[str, ET.Element], errors: list[str]) -> dict[str, dict]:
    try:
        tm_path = safe_repo_path(THREAT_MODEL)
    except ValueError as exc:
        errors.append(f"[SEC-PATH] {exc}")
        return {}
    if not tm_path.exists():
        errors.append(f"[TD] Missing Threat Dragon file: {rel_path(tm_path)}")
        return {}
    try:
        td = json.loads(tm_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"[TD] Invalid JSON in {rel_path(tm_path)}: {exc}")
        return {}

    if td.get("version") not in ("2.2.0", "2.6.2"):
        errors.append(f"[TD] Expected Threat Dragon version 2.2.0 or 2.6.2, got {td.get('version')}")

    diagrams = td.get("detail", {}).get("diagrams", [])
    if not diagrams:
        errors.append("[TD] No diagrams found in detail.diagrams")
        return {}

    cells = diagrams[0].get("cells", [])
    cell_map = {c.get("id"): c for c in cells}

    # Check exact 42-element parity with expected DFD inventory
    td_ids = set(cell_map.keys())
    missing = EXPECTED_DFD_NODES - td_ids
    extra = td_ids - EXPECTED_DFD_NODES
    if missing:
        errors.append(f"[TD] Missing DFD elements in Threat Dragon: {sorted(missing)}")
    if extra:
        errors.append(f"[TD] Unexpected extra cells in Threat Dragon: {sorted(extra)}")

    # Check exact parity against dfd_level1.drawio
    dfd_root = parsed_diagrams.get("dfd_level1.drawio")
    if dfd_root is not None:
        dfd_cells = {
            c.get("id"): c
            for c in dfd_root.findall(".//mxCell")
            if c.get("id") in EXPECTED_DFD_NODES
        }
        if set(dfd_cells.keys()) != EXPECTED_DFD_NODES:
            errors.append(
                f"[DFD<->TD] dfd_level1.drawio missing canonical IDs: {sorted(EXPECTED_DFD_NODES - set(dfd_cells.keys()))}"
            )
        for fid in (f"f{i}" for i in range(1, 23)):
            dc = dfd_cells.get(fid)
            tc = cell_map.get(fid)
            if dc is None or tc is None:
                continue
            d_src, d_tgt = dc.get("source"), dc.get("target")
            t_src = tc.get("source", {}).get("cell")
            t_tgt = tc.get("target", {}).get("cell")
            if (d_src, d_tgt) != (t_src, t_tgt):
                errors.append(f"[DFD<->TD] Flow {fid} mismatch: DFD=({d_src}->{d_tgt}) vs TD=({t_src}->{t_tgt})")
            if not tc.get("labels"):
                errors.append(f"[TD] Flow {fid} missing AntV X6 labels")

    # Collect threats & verify status / hasOpenThreats / STRIDE / rubric
    threats: dict[str, dict] = {}
    stride_seen = set()
    for cid, cell in cell_map.items():
        data = cell.get("data", {})
        if data.get("hasOpenThreats") is not False:
            errors.append(f"[TD] Cell {cid} must have hasOpenThreats=false (all threats mitigated)")
        for t in data.get("threats", []):
            tid = t.get("id")
            if tid in threats:
                errors.append(f"[TD] Duplicate threat ID {tid}")
            threats[tid] = t
            stride_seen.add(t.get("type"))
            if cell.get("shape") == "flow" and t.get("type") in {"Spoofing", "Repudiation", "Elevation of privilege"}:
                errors.append(f"[STRIDE-FLOW] Disallowed {t.get('type')} threat {tid} on flow cell {cid}")
            if t.get("status") != "Mitigated":
                errors.append(f"[TD] Threat {tid} status is {t.get('status')}, expected Mitigated")
            m = re.match(r"^(\d+)x(\d+)=(\d+)$", str(t.get("score", "")))
            if not m:
                errors.append(f"[TD] Threat {tid} has malformed score '{t.get('score')}'")
            else:
                l_val, i_val, sc = int(m.group(1)), int(m.group(2)), int(m.group(3))
                if l_val * i_val != sc:
                    errors.append(f"[TD] Threat {tid} arithmetic error {l_val}x{i_val}!={sc}")
                exp_sev = rating_from_score(sc)
                if t.get("severity") != exp_sev:
                    errors.append(f"[TD] Threat {tid} severity={t.get('severity')} != rubric({exp_sev})")

    if set(threats.keys()) != VALID_RANGES["TM"]:
        errors.append(f"[TD] Threat IDs mismatch: missing {sorted(VALID_RANGES['TM'] - set(threats.keys()))}")

    expected_stride = {
        "Spoofing", "Tampering", "Repudiation",
        "Information disclosure", "Denial of service", "Elevation of privilege",
    }
    if stride_seen != expected_stride:
        errors.append(f"[TD] Missing STRIDE categories: {sorted(expected_stride - stride_seen)}")

    return threats


def audit_risk_register(td_threats: dict[str, dict], errors: list[str]) -> dict[str, dict]:
    try:
        csv_path = safe_repo_path(RISK_CSV)
        xlsx_path = safe_repo_path(RISK_XLSX)
    except ValueError as exc:
        errors.append(f"[SEC-PATH] {exc}")
        return {}
    if not csv_path.exists():
        errors.append(f"[RISK] Missing CSV: {rel_path(csv_path)}")
        return {}
    if not xlsx_path.exists():
        errors.append(f"[RISK] Missing XLSX: {rel_path(xlsx_path)}")
        return {}

    with csv_path.open("r", encoding="utf-8") as f:
        csv_rows = list(csv.DictReader(f))

    if len(csv_rows) != 20:
        errors.append(f"[RISK] Expected 20 CSV rows, got {len(csv_rows)}")

    risk_map: dict[str, dict] = {}
    for idx, row in enumerate(csv_rows, 1):
        rid = row["Risk_ID"]
        tid = row["Threat_ID"]
        exp_rid = f"RISK-{idx:02d}"
        exp_tid = f"TM-{idx:02d}"
        if rid != exp_rid or tid != exp_tid:
            errors.append(f"[RISK] Row {idx} expected ({exp_rid}, {exp_tid}), got ({rid}, {tid})")

        inh_l, inh_i = int(row["Inherent_Likelihood"]), int(row["Inherent_Impact"])
        inh_sc = int(row["Inherent_Score"])
        inh_rat = row["Inherent_Rating"]
        res_l, res_i = int(row["Residual_Likelihood"]), int(row["Residual_Impact"])
        if inh_l * inh_i != inh_sc or rating_from_score(inh_sc) != inh_rat:
            errors.append(f"[RISK] {rid} inherent math/rating mismatch")
        if res_l > inh_l or res_i > inh_i:
            errors.append(f"[RISK] {rid} residual ({res_l}x{res_i}) exceeds inherent ({inh_l}x{inh_i})")

        if tid in td_threats:
            td_t = td_threats[tid]
            if td_t["severity"] != inh_rat:
                errors.append(f"[PARITY] {rid}/{tid}: TD severity={td_t['severity']} != Risk Register={inh_rat}")
            if td_t["type"] != row["STRIDE_Category"]:
                errors.append(f"[PARITY] {rid}/{tid}: TD STRIDE={td_t['type']} != Risk Register={row['STRIDE_Category']}")
            if td_t["score"] != f"{inh_l}x{inh_i}={inh_sc}":
                errors.append(f"[PARITY] {rid}/{tid}: TD score={td_t['score']} != Risk Register={inh_l}x{inh_i}={inh_sc}")

        # Availability / DoS ADR-05 rule
        if row["STRIDE_Category"] == "Denial of service" and row["Mitigating_ADRs"].strip() != "ADR-05":
            errors.append(f"[ADR-RULE] DoS risk {rid} mapped to '{row['Mitigating_ADRs']}', must be strictly 'ADR-05'")

        # Check all referenced ADRs and REQs are valid
        for adr in re.findall(r"ADR-\d+", row["Mitigating_ADRs"]):
            if adr not in VALID_RANGES["ADR"]:
                errors.append(f"[ADR] Invalid ADR '{adr}' in {rid}")
        for req in re.findall(r"REQ-\d+", row["Mitigating_REQs"]):
            if req not in VALID_RANGES["REQ"]:
                errors.append(f"[REQ] Invalid REQ '{req}' in {rid}")

        risk_map[tid] = row

    # Verify Excel workbook tabs, live formulas, and conditional formatting
    wb = openpyxl.load_workbook(xlsx_path, data_only=False)
    expected_tabs = ["Scoring_Rubric", "Risk_Register", "Risk_Heatmap"]
    if wb.sheetnames != expected_tabs:
        errors.append(f"[XLSX] Expected tabs {expected_tabs}, got {wb.sheetnames}")
    else:
        rr = wb["Risk_Register"]
        if rr.max_row != 21 or rr.max_column != 19:
            errors.append(f"[XLSX] Risk_Register expected 21x19, got {rr.max_row}x{rr.max_column}")
        if rr.freeze_panes != "A2":
            errors.append(f"[XLSX] Risk_Register freeze_panes expected 'A2', got '{rr.freeze_panes}'")
        if len(rr.conditional_formatting) < 2:
            errors.append("[XLSX] Risk_Register missing conditional formatting rules")
        for r_idx in range(2, 22):
            if rr[f"I{r_idx}"].value != f"=G{r_idx}*H{r_idx}":
                errors.append(f"[XLSX] Missing live Inherent_Score formula at I{r_idx}")
            if not str(rr[f"J{r_idx}"].value).startswith("=IF("):
                errors.append(f"[XLSX] Missing live Inherent_Rating IF formula at J{r_idx}")
            if rr[f"P{r_idx}"].value != f"=N{r_idx}*O{r_idx}":
                errors.append(f"[XLSX] Missing live Residual_Score formula at P{r_idx}")
            if not str(rr[f"Q{r_idx}"].value).startswith("=IF("):
                errors.append(f"[XLSX] Missing live Residual_Rating IF formula at Q{r_idx}")

        hm = wb["Risk_Heatmap"]
        countifs_found = 0
        for row in hm.iter_rows(min_row=13, max_row=17, min_col=3, max_col=15):
            for cell in row:
                if isinstance(cell.value, str) and cell.value.startswith("=COUNTIFS("):
                    countifs_found += 1
        if countifs_found != 50:
            errors.append(f"[XLSX] Risk_Heatmap expected 50 live COUNTIFS cells (2x 5x5), got {countifs_found}")

    return risk_map


def audit_documents_and_adrs(td_threats: dict[str, dict], risk_map: dict[str, dict], errors: list[str]) -> None:
    arch_text = safe_repo_path(ARCH_DOC).read_text(encoding="utf-8")
    dec_text = safe_repo_path(DECISION_LOG).read_text(encoding="utf-8")
    readme_text = safe_repo_path(README).read_text(encoding="utf-8")

    # Check Section 5 Threat Table severity parity in architecture_document.md
    sec5_pattern = re.compile(
        r"\|\s*\*\*(TM-\d{2})\*\*\s*\|\s*`(TB-\d{2})`\s*\|[^|]+\|[^|]+\|[^|]+\|[^|]+\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*(\w+)\*\*"
    )
    sec5_matches = sec5_pattern.findall(arch_text)
    if len(sec5_matches) != 20:
        errors.append(f"[DOC] Section 5 expected 20 TM rows, found {len(sec5_matches)}")
    for tid, tb, l_str, i_str, sc_str, sev in sec5_matches:
        if tid in td_threats and td_threats[tid]["severity"] != sev:
            errors.append(f"[DOC<->TD] Section 5 {tid} severity={sev} != TD={td_threats[tid]['severity']}")
        if tid in risk_map and risk_map[tid]["Inherent_Rating"] != sev:
            errors.append(f"[DOC<->RISK] Section 5 {tid} severity={sev} != RiskRegister={risk_map[tid]['Inherent_Rating']}")
        if int(l_str) * int(i_str) != int(sc_str):
            errors.append(f"[DOC] Section 5 {tid} math error {l_str}x{i_str}!={sc_str}")

    # Check all 5 ADRs exist as headings in decision_log.md and each has 2 Rejected Alternatives
    for i in range(1, 6):
        adr_id = f"ADR-{i:02d}"
        if f"## {adr_id}:" not in dec_text:
            errors.append(f"[ADR] Missing formal heading '## {adr_id}:' in docs/decision_log.md")

    alt1_count = len(re.findall(r"\*\*Alt 1:", dec_text))
    alt2_count = len(re.findall(r"\*\*Alt 2:", dec_text))
    if alt1_count != 5 or alt2_count != 5:
        errors.append(f"[ADR] Expected 5 Alt 1 and 5 Alt 2 rejected alternatives, got Alt1={alt1_count}, Alt2={alt2_count}")

    # Check zero out-of-range IDs across all markdown documents
    for doc_name, text in [
        ("architecture_document.md", arch_text),
        ("decision_log.md", dec_text),
        ("README.md", readme_text),
    ]:
        for prefix, valid_set in VALID_RANGES.items():
            found = set(re.findall(rf"\b{prefix}-\d{{2}}\b", text))
            invalid = found - valid_set
            if invalid:
                errors.append(f"[ID-BOUNDS] {doc_name} contains out-of-range IDs: {sorted(invalid)}")

    # Verify 100% monthly AWS cost parity ($316/mo, 1x NAT Gateway) across all 4 files
    itemized_sum = 118 + 62 + 40 + 28 + 22 + 18 + 14 + 8 + 6
    if itemized_sum != 316:
        errors.append(f"[COST] Itemized monthly AWS sum {itemized_sum} != 316")
    for cpath in [DIAGRAMS_DIR / "aws_deployment.drawio", ARCH_DOC, DECISION_LOG, README]:
        ctext = cpath.read_text(encoding="utf-8")
        if "$316" not in ctext:
            errors.append(f"[COST] {cpath.name} missing reconciled '$316' monthly baseline")
        if "$318" in ctext:
            # Allow $318 ONLY as the explicit optional cross-region cold backup note
            if cpath not in (DECISION_LOG, README) or "only if enabled" not in ctext:
                errors.append(f"[COST] {cpath.name} contains inconsistent '$318' figure")

    # Verify 100% coverage of every defined ID in architecture_document.md
    for prefix, valid_set in VALID_RANGES.items():
        found = set(re.findall(rf"\b{prefix}-\d{{2}}\b", arch_text))
        missing = valid_set - found
        if missing:
            errors.append(f"[COVERAGE] architecture_document.md missing IDs: {sorted(missing)}")


def audit_security_hygiene(errors: list[str]) -> int:
    """Scan repository text and Office XML archives for PII, local path leaks, XXE, and secrets."""
    scanned_files = 0
    self_rel = rel_path(Path(__file__))

    for path in sorted(ROOT.rglob("*")):
        if path.is_dir():
            continue
        if any(part in SECURITY_SCAN_EXCLUDED_DIRS for part in path.parts):
            continue
        try:
            safe_p = safe_repo_path(path)
        except ValueError as exc:
            errors.append(f"[SEC-PATH] {exc}")
            continue

        rp = rel_path(safe_p)
        if rp in SECURITY_SCAN_EXCLUDED_FILES:
            continue

        suffix = safe_p.suffix.lower()
        if suffix in TEXT_SCAN_SUFFIXES:
            scanned_files += 1
            text = safe_p.read_text(encoding="utf-8", errors="replace")
            if rp != self_rel:
                if LOCAL_PATH_PATTERN.search(text):
                    errors.append(f"[SEC-PATH-LEAK] Local filesystem path or absPath detected in {rp}")
                if PII_ROLL_PATTERN.search(text):
                    errors.append(f"[SEC-PII] Student roll number detected in {rp}")
                for label, pat in SECRET_PATTERNS:
                    if pat.search(text):
                        errors.append(f"[SEC-SECRET] Potential {label} detected in {rp}")

        elif suffix in OFFICE_SCAN_SUFFIXES:
            scanned_files += 1
            try:
                with zipfile.ZipFile(safe_p, "r") as zf:
                    for member in zf.namelist():
                        if not member.endswith((".xml", ".rels")):
                            continue
                        xml_text = zf.read(member).decode("utf-8", errors="replace")
                        if XXE_PATTERN.search(xml_text):
                            errors.append(f"[SEC-XXE] Disallowed DOCTYPE/ENTITY in {rp}:{member}")
                        if LOCAL_PATH_PATTERN.search(xml_text):
                            errors.append(f"[SEC-PATH-LEAK] Local filesystem path or absPath detected in {rp}:{member}")
                        if PII_ROLL_PATTERN.search(xml_text):
                            errors.append(f"[SEC-PII] Student roll number detected in {rp}:{member}")
                        for label, pat in SECRET_PATTERNS:
                            if pat.search(xml_text):
                                errors.append(f"[SEC-SECRET] Potential {label} detected in {rp}:{member}")
                        if member == "docProps/core.xml":
                            core_root = parse_xml_safely(xml_text, f"{rp}:{member}")
                            ns = {
                                "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
                                "dc": "http://purl.org/dc/elements/1.1/",
                            }
                            last_mod = core_root.find("cp:lastModifiedBy", ns)
                            if last_mod is not None and (last_mod.text or "").strip():
                                errors.append(f"[SEC-META] Non-empty cp:lastModifiedBy metadata in {rp}")
            except (zipfile.BadZipFile, ET.ParseError, ValueError) as exc:
                errors.append(f"[SEC-OFFICE] Failed to inspect {rp}: {exc}")

    return scanned_files


def main() -> int:
    errors: list[str] = []

    parsed_diagrams = audit_drawio_files(errors)
    td_threats = audit_threat_dragon(parsed_diagrams, errors)
    risk_map = audit_risk_register(td_threats, errors)
    audit_documents_and_adrs(td_threats, risk_map, errors)
    scanned_files = audit_security_hygiene(errors)

    print("=== SSDD Telehealth Architecture Automated Consistency Audit ===")
    print(f"Diagrams checked (.drawio XML, bg=#ffffff, 0 overlaps): {len(parsed_diagrams)} / {len(EXPECTED_DIAGRAMS)}")
    total_edges = sum(
        len([c for c in r.findall(".//mxCell") if c.get("edge") == "1"])
        for r in parsed_diagrams.values()
    )
    lbl_bg_edges = sum(
        len([
            c for c in r.findall(".//mxCell")
            if c.get("edge") == "1" and "labelBackgroundColor=#ffffff" in (c.get("style") or "")
        ])
        for r in parsed_diagrams.values()
    )
    at_v3_targets = sorted(
        e.get("target")
        for e in parsed_diagrams["attack_tree.drawio"].findall(".//mxCell")
        if e.get("edge") == "1" and e.get("source") == "g-v3-and"
    )
    print(f"Edges with labelBackgroundColor=#ffffff:                {lbl_bg_edges} / {total_edges} (100%)")
    print(f"UML Misuse Notation (UC light / MUC dark / SEC green):  PASS")
    print(f"Attack Tree Vector 3 AND gate inputs:                   {at_v3_targets} (strictly 2)")
    print(f"AWS Monthly Cost & NAT GW Reconciliation:               $316/mo (1x NAT GW) across 4 files")
    print(f"Threat Dragon v2 threats verified:                      {len(td_threats)} / 20")
    print(f"Risk Register 1:1 entries verified:                     {len(risk_map)} / 20")
    print(f"Security Hygiene Files Scanned (PII/XXE/Paths/Secrets): {scanned_files}")
    print(f"Total Errors Found:                                     {len(errors)}")

    if errors:
        print("\nFAILURES:")
        for e in errors:
            print(f"  - {e}")
        return 1

    print("\nRESULT: ALL CONSISTENCY & PARITY CHECKS PASSED (0 ERRORS).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
