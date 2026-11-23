import io
from typing import Dict, Any
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from datetime import datetime

def generate_scan_pdf_report(scan_data: Dict[str, Any]) -> io.BytesIO:
    """
    Generates a PDF security report for a scan.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontSize=20,
        textColor=colors.HexColor('#0B1020'),
        fontName='Helvetica-Bold',
        spaceAfter=4
    )
    
    sub_title = ParagraphStyle(
        'SubTitle',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.HexColor('#475569'),
        spaceAfter=15
    )

    heading2 = ParagraphStyle(
        'SecHeading',
        parent=styles['Heading2'],
        fontSize=13,
        textColor=colors.HexColor('#1E293B'),
        fontName='Helvetica-Bold',
        spaceBefore=12,
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontSize=9,
        textColor=colors.HexColor('#334155'),
        leading=13
    )

    callout_style = ParagraphStyle(
        'CalloutText',
        parent=styles['Normal'],
        fontSize=9,
        textColor=colors.HexColor('#0F172A'),
        leading=14
    )

    elements = []

    # Header / Branding
    elements.append(Paragraph("FILEGUARD AI — SECURITY & INTEGRITY REPORT", title_style))
    elements.append(Paragraph(f"Generated at: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')} | Automated Threat & Structure Audit", sub_title))
    elements.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#6366F1'), spaceAfter=15))

    # Top Overview Metadata Table
    meta_data = [
        [Paragraph("<b>File Name:</b>", body_style), Paragraph(str(scan_data.get('file_name', 'Unknown')), body_style),
         Paragraph("<b>Risk Score:</b>", body_style), Paragraph(f"<b>{scan_data.get('risk_score', 0)} / 100</b>", body_style)],
        [Paragraph("<b>File Size:</b>", body_style), Paragraph(f"{scan_data.get('file_size', 0):,} bytes", body_style),
         Paragraph("<b>Overall Status:</b>", body_style), Paragraph(f"<b>{scan_data.get('overall_status', 'UNKNOWN')}</b>", body_style)],
        [Paragraph("<b>Extension:</b>", body_style), Paragraph(str(scan_data.get('file_extension', '')), body_style),
         Paragraph("<b>Integrity:</b>", body_style), Paragraph(str(scan_data.get('integrity_status', 'PENDING')), body_style)],
        [Paragraph("<b>Detected Type:</b>", body_style), Paragraph(str(scan_data.get('detected_file_type', 'Unknown')), body_style),
         Paragraph("<b>Malware Status:</b>", body_style), Paragraph(str(scan_data.get('malware_status', 'PENDING')), body_style)],
        [Paragraph("<b>SHA-256 Hash:</b>", body_style), Paragraph(f"<font size=7>{scan_data.get('sha256_hash', 'N/A')}</font>", body_style),
         Paragraph("<b>Authenticity:</b>", body_style), Paragraph(str(scan_data.get('authenticity_status', 'N/A')), body_style)]
    ]

    meta_table = Table(meta_data, colWidths=[90, 200, 90, 160])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#F8FAFC')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#CBD5E1')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E2E8F0')),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 12))

    # Explanation Section ("What Does This Mean?")
    elements.append(Paragraph("ANALYSIS ASSESSMENT & PLAIN-LANGUAGE EXPLANATION", heading2))
    explanation_text = scan_data.get('explanation') or scan_data.get('summary') or "Analysis completed successfully."
    elements.append(Paragraph(explanation_text, callout_style))
    elements.append(Spacer(1, 10))

    # Findings Table
    elements.append(Paragraph("SECURITY FINDINGS & HEURISTICS", heading2))
    findings = scan_data.get('findings', [])
    if findings:
        finding_rows = [
            [Paragraph("<b>Engine</b>", body_style),
             Paragraph("<b>Severity</b>", body_style),
             Paragraph("<b>Type</b>", body_style),
             Paragraph("<b>Description</b>", body_style)]
        ]
        for f in findings:
            finding_rows.append([
                Paragraph(str(f.get('engine_name', '')), body_style),
                Paragraph(str(f.get('severity', '')), body_style),
                Paragraph(str(f.get('finding_type', '')), body_style),
                Paragraph(str(f.get('description', '')), body_style)
            ])
        f_table = Table(finding_rows, colWidths=[100, 70, 110, 260])
        f_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#EEF2F6')),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#CBD5E1')),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E2E8F0')),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ]))
        elements.append(f_table)
    else:
        elements.append(Paragraph("No suspicious indicators or signatures were identified by the configured engines.", body_style))

    elements.append(Spacer(1, 10))

    # Recommendations
    elements.append(Paragraph("ACTIONABLE RECOMMENDATIONS", heading2))
    recs = scan_data.get('recommendations', [])
    if recs:
        for r in recs:
            elements.append(Paragraph(f"• {r}", body_style))
    else:
        elements.append(Paragraph("• Exercise standard caution when installing downloaded executables.", body_style))

    elements.append(Spacer(1, 10))

    # Limitations & Disclaimer
    elements.append(Paragraph("SECURITY LIMITATIONS & DISCLAIMER", heading2))
    elements.append(Paragraph(
        "Static scanning inspects signatures and structure without dynamic execution. Benign scan results do not guarantee runtime safety. FILEGUARD AI provides advisory insights based on heuristic pattern matching and local signature analysis.",
        ParagraphStyle('Disclaimer', parent=styles['Normal'], fontSize=8, textColor=colors.HexColor('#64748B'), leading=11)
    ))

    doc.build(elements)
    buffer.seek(0)
    return buffer
