"""Generation du rapport PDF d'un site (KPI, risque, vulnerabilites, attaques, IA)."""
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app import models

STATUS_LABEL = {
    "secure": "Securise",
    "suspicious": "Suspect",
    "under_attack": "Sous attaque",
    "offline": "Hors ligne",
}
SEV_LABEL = {"high": "Elevee", "medium": "Moyenne", "low": "Faible"}


def _risk_color(score: float):
    if score >= 70:
        return colors.HexColor("#d6293f")
    if score >= 40:
        return colors.HexColor("#c98a0a")
    return colors.HexColor("#14998f")


def build_site_report(site: models.Site) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                            title=f"Rapport {site.code}")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=18, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12, spaceBefore=14, spaceAfter=6,
                        textColor=colors.HexColor("#0c5c58"))
    small = ParagraphStyle("small", parent=ss["Normal"], fontSize=8.5, textColor=colors.grey)
    body = ParagraphStyle("body", parent=ss["Normal"], fontSize=10, leading=14)

    story = [
        Paragraph("CyberGIS Telecom - Rapport de site", h1),
        Paragraph(f"{escape(site.name)} ({escape(site.code)}) - genere le "
                  f"{datetime.now().strftime('%d/%m/%Y %H:%M')}", small),
        Spacer(1, 10),
    ]

    score = round(site.risk_score)
    summary = Table(
        [[f"Statut: {STATUS_LABEL.get(site.status.value, site.status.value)}",
          f"Score de risque: {score}/100", f"Confiance IA: {site.risk_confidence}%"]],
        colWidths=[5.5 * cm, 5.5 * cm, 5.5 * cm])
    summary.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.6, colors.lightgrey),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f4f7fa")),
        ("TEXTCOLOR", (1, 0), (1, 0), _risk_color(site.risk_score)),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))
    story += [summary, Paragraph("Indicateurs (KPI) et trafic", h2)]

    kpi = Table([
        ["Disponibilite", f"{site.uptime_pct}%", "Latence", f"{site.latency_ms} ms"],
        ["Debit", f"{site.throughput_gbps} Gbps", "Utilisateurs", f"{site.users_connected:,}".replace(",", " ")],
        ["Trafic entrant", f"{site.traffic_in_gbps} Gbps", "Trafic sortant", f"{site.traffic_out_gbps} Gbps"],
        ["Region", escape(site.region or "-"), "Position", f"{site.lat:.4f}, {site.lng:.4f}"],
    ], colWidths=[3.6 * cm, 4.6 * cm, 3.6 * cm, 4.6 * cm])
    kpi.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9.5), ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(kpi)

    story.append(Paragraph("Vulnerabilites", h2))
    vulns = [v for v in site.vulnerabilities if not v.resolved]
    if vulns:
        rows = [["Vulnerabilite", "Severite", "Detectee le"]] + [
            [Paragraph(escape(v.name), body), SEV_LABEL.get(v.severity.value, v.severity.value),
             v.detected_at.strftime("%d/%m/%Y")] for v in vulns]
        t = Table(rows, colWidths=[10 * cm, 3 * cm, 3.4 * cm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eef5")),
                               ("FONTSIZE", (0, 0), (-1, -1), 9), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(t)
    else:
        story.append(Paragraph("Aucune vulnerabilite ouverte.", body))

    story.append(Paragraph("Historique d'attaques", h2))
    attacks = sorted(site.attacks, key=lambda a: a.occurred_at, reverse=True)[:15]
    if attacks:
        rows = [["Evenement", "Severite", "Date"]] + [
            [Paragraph(escape(a.name), body), SEV_LABEL.get(a.severity.value, a.severity.value),
             a.occurred_at.strftime("%d/%m/%Y %H:%M")] for a in attacks]
        t = Table(rows, colWidths=[9 * cm, 3 * cm, 4.4 * cm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eef5")),
                               ("FONTSIZE", (0, 0), (-1, -1), 9), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(t)
    else:
        story.append(Paragraph("Aucun incident enregistre.", body))

    story += [Paragraph("Analyse IA", h2), Paragraph(escape(site.ai_prediction or "-"), body),
              Spacer(1, 14),
              Paragraph("Score calcule par le modele de risque de la plateforme. Tant que le modele n'est pas "
                        "reentraine sur des incidents reels etiquetes, il s'agit d'une estimation indicative.", small)]
    doc.build(story)
    return buf.getvalue()
