"""
Cloud Security Posture Assessment
AWS environment assessment against CIS AWS Foundations Benchmark v1.4
and NIST Cybersecurity Framework v1.1.

Author: Brian Pascal
GitHub: github.com/Bphavin1/cloud-security-posture-assessment
"""

import json
import os
import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)

# ── COLORS ─────────────────────────────────────────────────────────────────────
NAVY    = colors.HexColor("#1B2A4A")
CIS_B   = colors.HexColor("#2C5F8A")
CRIT    = colors.HexColor("#C0392B")
HIGH    = colors.HexColor("#E67E22")
MED     = colors.HexColor("#F39C12")
LOW_C   = colors.HexColor("#27AE60")
GRAY    = colors.HexColor("#7F8C8D")
LIGHT   = colors.HexColor("#ECF0F1")
DKGRAY  = colors.HexColor("#2C3E50")
WHITE   = colors.white

SEV_COLORS = {"Critical": CRIT, "High": HIGH, "Medium": MED, "Low": LOW_C}
SEV_SCORES = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

NIST_FUNCTIONS = {
    "Identify":  ["ID.AM", "ID.BE", "ID.GV", "ID.RA", "ID.RM"],
    "Protect":   ["PR.AC", "PR.AT", "PR.DS", "PR.IP", "PR.MA", "PR.PT"],
    "Detect":    ["DE.AE", "DE.CM", "DE.DP"],
    "Respond":   ["RS.RP", "RS.CO", "RS.AN", "RS.MI", "RS.IM"],
    "Recover":   ["RC.RP", "RC.IM", "RC.CO"],
}


def esc(text):
    """Escape angle brackets for reportlab Paragraph HTML parser."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def pstyle(name, **kwargs):
    base = getSampleStyleSheet()["Normal"]
    return ParagraphStyle(name, parent=base, **kwargs)


def load_findings():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(script_dir, "sample_findings.json")
    with open(path) as f:
        data = json.load(f)
    return data["assessment_metadata"], data["findings"]


def check_live_aws():
    try:
        import boto3
        sts = boto3.client("sts")
        sts.get_caller_identity()
        return True
    except Exception:
        return False


def compute_risk(findings):
    if not findings:
        return 0, "LOW RISK", LOW_C
    raw = sum(SEV_SCORES.get(f["severity"], 0) for f in findings)
    max_possible = len(findings) * 4
    pct = round((raw / max_possible) * 100)
    if pct >= 76:
        return pct, "CRITICAL RISK", CRIT
    elif pct >= 51:
        return pct, "HIGH RISK", HIGH
    elif pct >= 26:
        return pct, "MEDIUM RISK", MED
    return pct, "LOW RISK", LOW_C


def sev_counts(finds):
    c = {"Critical":0,"High":0,"Medium":0,"Low":0}
    for f in finds:
        c[f["severity"]] = c.get(f["severity"],0) + 1
    return c


def map_nist_function(nist_mapping):
    mapping_str = nist_mapping.upper()
    for fn, prefixes in NIST_FUNCTIONS.items():
        if any(p in mapping_str for p in prefixes):
            return fn
    return "Identify"


def section_header(title, color=NAVY):
    t = Table([[Paragraph(title, pstyle("sh", fontSize=12, textColor=WHITE,
                                         fontName="Helvetica-Bold"))]],
              colWidths=[7*inch])
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), color),
        ("TOPPADDING",    (0,0), (-1,-1), 8),
        ("BOTTOMPADDING", (0,0), (-1,-1), 8),
        ("LEFTPADDING",   (0,0), (-1,-1), 10),
    ]))
    return t


def findings_table(finds, accent):
    hdr = [["ID", "Resource (truncated)", "Severity", "CIS Benchmark", "NIST CSF"]]
    rows = []
    for f in finds:
        resource_short = f["resource"][:45] + ("..." if len(f["resource"]) > 45 else "")
        rows.append([
            f["id"],
            Paragraph(resource_short, pstyle("r", fontSize=7, textColor=DKGRAY)),
            f["severity"],
            Paragraph(f["cis_benchmark"][:50], pstyle("c", fontSize=7, textColor=DKGRAY)),
            Paragraph(f["nist_csf_mapping"], pstyle("n", fontSize=7, textColor=DKGRAY)),
        ])
    data = hdr + rows
    t = Table(data, colWidths=[0.7*inch, 1.9*inch, 0.8*inch, 2.1*inch, 1.4*inch])
    sty = [
        ("BACKGROUND",    (0,0), (-1,0), accent),
        ("TEXTCOLOR",     (0,0), (-1,0), WHITE),
        ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 8),
        ("ALIGN",         (0,0), (0,-1), "CENTER"),
        ("ALIGN",         (2,0), (2,-1), "CENTER"),
        ("VALIGN",        (0,0), (-1,-1), "TOP"),
        ("ROWHEIGHT",     (0,0), (0,0), 18),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [LIGHT, WHITE]),
        ("BOX",           (0,0), (-1,-1), 0.5, GRAY),
        ("INNERGRID",     (0,0), (-1,-1), 0.3, GRAY),
    ]
    for i, f in enumerate(finds, 1):
        c = SEV_COLORS.get(f["severity"], GRAY)
        sty += [("TEXTCOLOR",(2,i),(2,i),c), ("FONTNAME",(2,i),(2,i),"Helvetica-Bold")]
    t.setStyle(TableStyle(sty))
    return t


def build_pdf(meta, findings, output_path):
    doc = SimpleDocTemplate(
        output_path, pagesize=letter,
        leftMargin=0.75*inch, rightMargin=0.75*inch,
        topMargin=0.75*inch, bottomMargin=0.75*inch
    )
    story = []
    risk_pct, risk_rating, risk_color = compute_risk(findings)
    sc = sev_counts(findings)
    by_service = {}
    for f in findings:
        by_service.setdefault(f["service"], []).append(f)

    # ── COVER ─────────────────────────────────────────────────────────────────
    cover = Table([[
        Paragraph("Cloud Security Posture Assessment",
                  pstyle("cT", fontSize=20, textColor=WHITE, alignment=TA_CENTER,
                         fontName="Helvetica-Bold", spaceAfter=6)),
        Paragraph("AWS Environment  |  CIS AWS Foundations Benchmark v1.4  |  NIST CSF v1.1",
                  pstyle("cS", fontSize=9, textColor=colors.HexColor("#BDC3C7"),
                         alignment=TA_CENTER, spaceAfter=4)),
        Paragraph(
            f"Organization: {meta['organization']}  |  AWS Account: {meta['aws_account_id']}<br/>"
            f"Assessed By: {meta['assessed_by']}  |  Date: {meta['assessment_date']}  |  "
            f"Scope: {meta['assessment_scope']}",
            pstyle("cM", fontSize=8, textColor=GRAY, alignment=TA_CENTER)
        ),
    ]], colWidths=[7*inch])
    cover.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), NAVY),
        ("TOPPADDING",    (0,0), (-1,-1), 30),
        ("BOTTOMPADDING", (0,0), (-1,-1), 30),
        ("LEFTPADDING",   (0,0), (-1,-1), 20),
        ("RIGHTPADDING",  (0,0), (-1,-1), 20),
        ("BOX",           (0,0), (-1,-1), 1, colors.HexColor("#2C4A7A")),
    ]))
    story.append(cover)
    story.append(Spacer(1, 0.25*inch))

    # ── EXECUTIVE SUMMARY ─────────────────────────────────────────────────────
    story.append(section_header("EXECUTIVE SUMMARY"))
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph(
        f"This report presents the results of a cloud security posture assessment conducted against the AWS "
        f"environment of {meta['organization']} (Account ID: {meta['aws_account_id']}). The assessment "
        f"evaluated {len(findings)} findings across {len(by_service)} service areas — IAM, S3, EC2, "
        f"CloudTrail, and AWS Config — against the CIS AWS Foundations Benchmark v1.4 and the NIST "
        f"Cybersecurity Framework v1.1.",
        pstyle("b1", fontSize=9, textColor=DKGRAY, leading=14, spaceAfter=6)
    ))
    story.append(Paragraph(
        f"The environment presents a <b>{risk_rating}</b> posture with a risk score of <b>{risk_pct}%</b>. "
        f"Critical issues include publicly accessible S3 buckets containing internal data, IAM root account "
        f"access keys that should not exist, exposed SSH and RDP from 0.0.0.0/0, and CloudTrail not "
        f"enabled in all regions. Immediate remediation of the {sc['Critical']} critical findings is required "
        f"to prevent data breach, unauthorized access, or regulatory compliance violations.",
        pstyle("b2", fontSize=9, textColor=DKGRAY, leading=14, spaceAfter=10)
    ))

    # Score bar
    score_t = Table([[
        Paragraph("OVERALL RISK SCORE", pstyle("sl", fontSize=9, textColor=WHITE,
                                                fontName="Helvetica-Bold", alignment=TA_CENTER)),
        Paragraph(f"{risk_pct}%", pstyle("sv", fontSize=26, textColor=WHITE,
                                          fontName="Helvetica-Bold", alignment=TA_CENTER)),
        Paragraph(risk_rating, pstyle("sr", fontSize=11, textColor=WHITE,
                                       fontName="Helvetica-Bold", alignment=TA_CENTER)),
    ]], colWidths=[2*inch, 2.5*inch, 2.5*inch])
    score_t.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), risk_color),
        ("TOPPADDING",    (0,0), (-1,-1), 12),
        ("BOTTOMPADDING", (0,0), (-1,-1), 12),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
    ]))
    story.append(score_t)
    story.append(Spacer(1, 0.15*inch))

    # Service summary table
    svc_hdr = [["Service", "Total", "Critical", "High", "Medium", "Low"]]
    svc_rows = []
    for svc in ["IAM", "S3", "EC2", "CloudTrail", "Config"]:
        sv = by_service.get(svc, [])
        c2 = sev_counts(sv)
        svc_rows.append([svc, str(len(sv)), str(c2["Critical"]),
                         str(c2["High"]), str(c2["Medium"]), str(c2["Low"])])
    total_row = ["TOTAL", str(len(findings)), str(sc["Critical"]),
                 str(sc["High"]), str(sc["Medium"]), str(sc["Low"])]
    svc_data = svc_hdr + svc_rows + [total_row]
    svc_t = Table(svc_data, colWidths=[1.3*inch]+[0.9*inch]*5)
    svc_t.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0), NAVY),
        ("TEXTCOLOR",     (0,0), (-1,0), WHITE),
        ("FONTNAME",      (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 9),
        ("ALIGN",         (0,0), (-1,-1), "CENTER"),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        ("ROWHEIGHT",     (0,0), (-1,-1), 20),
        ("TEXTCOLOR",     (2,1), (2,-1), CRIT),
        ("TEXTCOLOR",     (3,1), (3,-1), HIGH),
        ("ROWBACKGROUNDS",(0,1), (-1,-2), [LIGHT, WHITE]),
        ("BACKGROUND",    (0,-1), (-1,-1), colors.HexColor("#DFE6E9")),
        ("FONTNAME",      (0,-1), (-1,-1), "Helvetica-Bold"),
        ("BOX",           (0,0), (-1,-1), 0.5, GRAY),
        ("INNERGRID",     (0,0), (-1,-1), 0.3, GRAY),
    ]))
    story.append(svc_t)
    story.append(PageBreak())

    # ── PER-SERVICE FINDINGS ──────────────────────────────────────────────────
    svc_colors = {"IAM": CIS_B, "S3": NAVY, "EC2": colors.HexColor("#8E44AD"),
                  "CloudTrail": colors.HexColor("#16A085"), "Config": colors.HexColor("#2E4057")}

    for svc in ["IAM", "S3", "EC2", "CloudTrail", "Config"]:
        sv = by_service.get(svc, [])
        if not sv:
            continue
        accent = svc_colors.get(svc, NAVY)
        story.append(section_header(f"{svc} FINDINGS", accent))
        story.append(Spacer(1, 0.1*inch))
        story.append(findings_table(sv, accent))
        story.append(Spacer(1, 0.1*inch))

        # Critical/High detail cards
        for f in sv:
            if f["severity"] not in ("Critical", "High"):
                continue
            c = SEV_COLORS[f["severity"]]
            hdr = Table([[
                Paragraph(f"{f['id']}  |  {f['title']}",
                          pstyle("fh", fontSize=8, textColor=WHITE, fontName="Helvetica-Bold")),
                Paragraph(f["severity"],
                          pstyle("fs", fontSize=8, textColor=WHITE, fontName="Helvetica-Bold",
                                 alignment=TA_RIGHT)),
            ]], colWidths=[5.5*inch, 1.5*inch])
            hdr.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,-1),c),
                ("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5),
                ("LEFTPADDING",(0,0),(-1,-1),8),("RIGHTPADDING",(0,0),(-1,-1),8),
            ]))
            detail = Table([
                [Paragraph("<b>Resource:</b>", pstyle("dl",fontSize=8,textColor=NAVY)),
                 Paragraph(f["resource"][:80], pstyle("dv",fontSize=8,textColor=DKGRAY))],
                [Paragraph("<b>Finding:</b>", pstyle("dl2",fontSize=8,textColor=NAVY)),
                 Paragraph(f["description"][:200], pstyle("dv2",fontSize=8,textColor=DKGRAY,leading=12))],
                [Paragraph("<b>CIS:</b>", pstyle("dl3",fontSize=8,textColor=NAVY)),
                 Paragraph(f["cis_benchmark"], pstyle("dv3",fontSize=8,textColor=DKGRAY))],
                [Paragraph("<b>Remediation:</b>", pstyle("dl4",fontSize=8,textColor=NAVY)),
                 Paragraph(f["remediation_summary"], pstyle("dv4",fontSize=8,textColor=DKGRAY,leading=12))],
                [Paragraph("<b>CLI Fix:</b>", pstyle("dl5",fontSize=8,textColor=NAVY)),
                 Paragraph(f"<font name='Courier' size='7'>{esc(f['remediation_cli'][:120])}</font>",
                           pstyle("dv5",fontSize=8,textColor=colors.HexColor("#2980B9")))],
            ], colWidths=[0.85*inch, 6.15*inch])
            detail.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,-1),LIGHT),
                ("TOPPADDING",(0,0),(-1,-1),4),("BOTTOMPADDING",(0,0),(-1,-1),4),
                ("LEFTPADDING",(0,0),(-1,-1),8),("VALIGN",(0,0),(-1,-1),"TOP"),
                ("LINEBELOW",(0,0),(-1,-2),0.3,GRAY),
            ]))
            story.append(KeepTogether([hdr, detail, Spacer(1,0.08*inch)]))

        story.append(PageBreak())

    # ── NIST CSF MAPPING ──────────────────────────────────────────────────────
    story.append(section_header("NIST CSF MAPPING", CIS_B))
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph(
        "The following table maps each finding to a NIST CSF function to show which cybersecurity domains "
        "have the highest concentration of risk in this environment.",
        pstyle("nb",fontSize=9,textColor=DKGRAY,leading=13,spaceAfter=8)
    ))

    nist_data = [["CSF Function", "Finding Count", "Critical", "High", "Score", "Status"]]
    status_labels = {(0,30):"Compliant",(31,60):"Needs Improvement",(61,100):"Non-Compliant"}
    for fn in ["Identify","Protect","Detect","Respond","Recover"]:
        fn_finds = []
        for f in findings:
            for prefix in NIST_FUNCTIONS[fn]:
                if prefix in f["nist_csf_mapping"]:
                    fn_finds.append(f)
                    break
        c2 = sev_counts(fn_finds)
        pct, _, rc = compute_risk(fn_finds)
        status = "Non-Compliant" if pct >= 61 else "Needs Improvement" if pct >= 31 else "Compliant"
        nist_data.append([fn, str(len(fn_finds)), str(c2["Critical"]), str(c2["High"]),
                          f"{pct}%", status])

    nist_t = Table(nist_data, colWidths=[1.3*inch, 1.0*inch, 0.8*inch, 0.8*inch, 0.8*inch, 2.1*inch])
    nist_sty = [
        ("BACKGROUND",(0,0),(-1,0),CIS_B),("TEXTCOLOR",(0,0),(-1,0),WHITE),
        ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),9),
        ("ALIGN",(0,0),(-1,-1),"CENTER"),("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("ROWHEIGHT",(0,0),(-1,-1),22),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[LIGHT,WHITE]),
        ("BOX",(0,0),(-1,-1),0.5,GRAY),("INNERGRID",(0,0),(-1,-1),0.3,GRAY),
    ]
    for i, fn in enumerate(["Identify","Protect","Detect","Respond","Recover"], 1):
        fn_finds = [f for f in findings
                    if any(p in f["nist_csf_mapping"] for p in NIST_FUNCTIONS[fn])]
        pct, _, _ = compute_risk(fn_finds)
        c = CRIT if pct >= 61 else HIGH if pct >= 31 else LOW_C
        nist_sty += [("TEXTCOLOR",(5,i),(5,i),c),("FONTNAME",(5,i),(5,i),"Helvetica-Bold")]
    nist_t.setStyle(TableStyle(nist_sty))
    story.append(nist_t)
    story.append(PageBreak())

    # ── REMEDIATION ROADMAP ───────────────────────────────────────────────────
    story.append(section_header("REMEDIATION ROADMAP"))
    story.append(Spacer(1, 0.1*inch))

    def remo_section(title, finds, color):
        story.append(Paragraph(title, pstyle("rh",fontSize=10,textColor=color,
                                              fontName="Helvetica-Bold",spaceAfter=6)))
        for i, f in enumerate(finds, 1):
            story.append(Paragraph(
                f"  {i}. <b>[{f['id']}]</b> {f['title']} — {f['remediation_summary']}",
                pstyle("ri",fontSize=8,textColor=DKGRAY,leading=12,spaceAfter=4)
            ))
            cli = f.get("remediation_cli","")
            if cli and color in (CRIT, HIGH):
                story.append(Paragraph(
                    f"     <font name='Courier' size='7'>{esc(cli[:110])}</font>",
                    pstyle("cli",fontSize=7,textColor=CIS_B,spaceAfter=6)
                ))

    remo_section("Priority 1 — Critical (Fix Within 48 Hours)",
                 [f for f in findings if f["severity"]=="Critical"], CRIT)
    story.append(Spacer(1,0.1*inch))
    remo_section("Priority 2 — High (Fix Within 2 Weeks)",
                 [f for f in findings if f["severity"]=="High"], HIGH)
    story.append(Spacer(1,0.1*inch))
    remo_section("Priority 3 — Medium (Fix Within 30 Days)",
                 [f for f in findings if f["severity"]=="Medium"], MED)

    # Footer
    story.append(Spacer(1,0.15*inch))
    story.append(HRFlowable(width="100%",thickness=0.5,color=GRAY))
    story.append(Paragraph(
        "Cloud Security Posture Assessment  |  AWS CIS Benchmark v1.4 + NIST CSF v1.1  |  "
        "Brian Pascal  |  github.com/Bphavin1/cloud-security-posture-assessment",
        pstyle("ft",fontSize=7,textColor=GRAY,alignment=TA_CENTER)
    ))
    doc.build(story)
    print(f"[+] PDF saved: {output_path}")


def main():
    print("=" * 60)
    print("  Cloud Security Posture Assessment")
    print("  CIS AWS Foundations Benchmark v1.4 | NIST CSF v1.1")
    print("  Author: Brian Pascal")
    print("=" * 60)

    live = check_live_aws()
    if live:
        print("\n[+] AWS credentials detected — live assessment mode")
        print("    (Live boto3 assessment not fully implemented in this version)")
        print("    Proceeding with sample findings for demonstration\n")
    else:
        print("\n[*] Running in DEMO MODE — using sample_findings.json")
        print("    Configure AWS credentials (aws configure) to run live assessment\n")

    meta, findings = load_findings()

    print(f"[*] Organization: {meta['organization']} (Account: {meta['aws_account_id']})")
    print(f"[*] Loaded {len(findings)} findings\n")

    sc = sev_counts(findings)
    by_svc = {}
    for f in findings:
        by_svc.setdefault(f["service"], []).append(f)

    print("  Service Breakdown:")
    for svc, sv in by_svc.items():
        c2 = sev_counts(sv)
        print(f"    {svc:<15} {len(sv):>2} findings  (Crit: {c2['Critical']}  High: {c2['High']})")

    risk_pct, risk_rating, _ = compute_risk(findings)
    print(f"\n  Overall Risk Score: {risk_pct}% — {risk_rating}")
    print(f"  Critical: {sc['Critical']}  High: {sc['High']}  "
          f"Medium: {sc['Medium']}  Low: {sc['Low']}")

    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_path = os.path.join(script_dir, "Cloud_Security_Posture_Assessment.pdf")
    build_pdf(meta, findings, output_path)
    print("\n[+] Assessment complete")


if __name__ == "__main__":
    main()
