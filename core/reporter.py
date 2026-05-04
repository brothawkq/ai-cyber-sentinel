"""
core/reporter.py — PDF & Excel Rapor Üreticisi
═══════════════════════════════════════════════
PDF  : reportlab — grafik + tablo + özet
Excel: openpyxl  — 3 sekme: Özet / Uyarılar / İstatistik
"""

import io
import logging
from datetime import datetime
from pathlib import Path

import pandas as pd

logger = logging.getLogger(__name__)

_SEV_TR = {
    "critical": "Kritik",
    "high":     "Yüksek",
    "medium":   "Orta",
    "low":      "Düşük",
}

_SEV_BG  = {"critical":"FEF2F2","high":"FFF7ED","medium":"FEFCE8","low":"F0FDF4"}
_SEV_TXT = {"critical":"991B1B","high":"9A3412","medium":"854D0E","low":"166534"}


class ReportGenerator:
    def __init__(self):
        self._generated_at = datetime.now().strftime("%d.%m.%Y %H:%M")

    # ═══════════════════════════════════════════════════════════
    # PDF
    # ═══════════════════════════════════════════════════════════

    def build_pdf(self, alert_df: pd.DataFrame, summary: dict, days: int = 30) -> bytes:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.lib import colors
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer,
            Table, TableStyle, HRFlowable, PageBreak,
        )
        from reportlab.lib.enums import TA_CENTER

        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4,
                                leftMargin=2*cm, rightMargin=2*cm,
                                topMargin=2*cm,  bottomMargin=2*cm)
        s   = getSampleStyleSheet()

        def style(name, **kw):
            return ParagraphStyle(name, parent=s["Normal"], **kw)

        title_s  = style("t",  fontSize=22, textColor=colors.HexColor("#1e293b"), spaceAfter=4)
        sub_s    = style("su", fontSize=10, textColor=colors.HexColor("#64748b"), spaceAfter=2)
        h2_s     = style("h2", fontSize=13, textColor=colors.HexColor("#1e293b"),
                         spaceBefore=14, spaceAfter=6, fontName="Helvetica-Bold")
        body_s   = style("bo", fontSize=9,  textColor=colors.HexColor("#334155"), leading=14)
        ml_s     = style("ml", fontSize=8,  textColor=colors.HexColor("#64748b"), alignment=TA_CENTER)
        mv_s     = style("mv", fontSize=20, textColor=colors.HexColor("#1e293b"),
                         alignment=TA_CENTER, leading=24)
        foot_s   = style("ft", fontSize=7,  textColor=colors.HexColor("#94a3b8"),
                         alignment=TA_CENTER, spaceBefore=4)

        story = []

        # Başlık
        story += [
            Spacer(1, 0.3*cm),
            Paragraph("AI Cyber Sentinel", title_s),
            Paragraph(f"Güvenlik Raporu — Son {days} Gün  |  {self._generated_at}", sub_s),
            HRFlowable(width="100%", thickness=2,
                       color=colors.HexColor("#3b82f6"), spaceAfter=14),
        ]

        # Metrik kartları
        story.append(Paragraph("Özet", h2_s))
        total   = summary.get("total_alerts", 0) or 0
        crit    = summary.get("critical",     0) or 0
        high_c  = summary.get("high",         0) or 0
        uniq_ip = summary.get("unique_ips",   0) or 0

        m_data = [
            [Paragraph(l, ml_s) for l in ("Toplam Uyarı","Kritik","Yüksek","Benzersiz IP")],
            [Paragraph(str(v), mv_s) for v in (total, crit, high_c, uniq_ip)],
        ]
        m_table = Table(m_data, colWidths=[4.2*cm]*4)
        m_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0),(-1,-1), colors.HexColor("#f8fafc")),
            ("BACKGROUND", (1,0),(1,1),   colors.HexColor("#fef2f2")),
            ("BACKGROUND", (2,0),(2,1),   colors.HexColor("#fff7ed")),
            ("BOX",(0,0),(0,1),0.5,colors.HexColor("#e2e8f0")),
            ("BOX",(1,0),(1,1),0.5,colors.HexColor("#fca5a5")),
            ("BOX",(2,0),(2,1),0.5,colors.HexColor("#fdba74")),
            ("BOX",(3,0),(3,1),0.5,colors.HexColor("#e2e8f0")),
            ("TOPPADDING",(0,0),(-1,-1),8),
            ("BOTTOMPADDING",(0,0),(-1,-1),8),
        ]))
        story += [m_table, Spacer(1, 0.4*cm)]

        def make_table(headers, rows, col_widths):
            data = [headers] + rows
            t = Table(data, colWidths=col_widths, repeatRows=1)
            t.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0,0),(-1,0), colors.white),
                ("FONTNAME",  (0,0),(-1,0), "Helvetica-Bold"),
                ("FONTSIZE",  (0,0),(-1,-1), 9),
                ("ROWBACKGROUNDS",(0,1),(-1,-1),
                 [colors.HexColor("#f8fafc"), colors.white]),
                ("GRID",(0,0),(-1,-1),0.3,colors.HexColor("#e2e8f0")),
                ("ALIGN",(1,0),(-1,-1),"CENTER"),
                ("TOPPADDING",(0,0),(-1,-1),5),
                ("BOTTOMPADDING",(0,0),(-1,-1),5),
                ("LEFTPADDING",(0,0),(-1,-1),8),
            ]))
            return t

        # Şiddet dağılımı
        if not alert_df.empty and "severity" in alert_df.columns:
            story.append(Paragraph("Şiddet Dağılımı", h2_s))
            rows = [
                [_SEV_TR.get(str(s), str(s)), str(c),
                 f"%{100*c/len(alert_df):.1f}"]
                for s, c in alert_df["severity"].value_counts().items()
            ]
            story += [make_table(["Şiddet","Sayı","Oran"],
                                 rows, [5*cm,4*cm,4*cm]),
                      Spacer(1,0.3*cm)]

        # Saldırı türleri
        if not alert_df.empty and "attack_type" in alert_df.columns:
            story.append(Paragraph("En Sık Saldırı Türleri", h2_s))
            rows = [[str(a), str(c)]
                    for a, c in alert_df["attack_type"].value_counts().head(8).items()]
            story += [make_table(["Saldırı Türü","Sayı"],
                                 rows, [10*cm,3*cm]),
                      Spacer(1,0.3*cm)]

        # Detay tablo
        if not alert_df.empty:
            story.append(PageBreak())
            story.append(Paragraph("Uyarı Detayları", h2_s))
            story.append(Paragraph(
                f"Son {days} günde tespit edilen {min(len(alert_df),50)} uyarı "
                f"(toplam {len(alert_df)})", body_s))
            story.append(Spacer(1, 0.2*cm))

            cols = [c for c in
                    ["timestamp","source_ip","attack_type","severity","description"]
                    if c in alert_df.columns]
            sub  = alert_df[cols].head(50).copy()
            sub["timestamp"] = sub["timestamp"].astype(str).str[:16]
            if "severity" in sub.columns:
                sub["severity"] = sub["severity"].map(
                    lambda x: _SEV_TR.get(str(x), str(x)))

            hdrs = {"timestamp":"Tarih/Saat","source_ip":"Kaynak IP",
                    "attack_type":"Saldırı Türü","severity":"Şiddet",
                    "description":"Açıklama"}
            cw   = {"timestamp":3.2*cm,"source_ip":3*cm,
                    "attack_type":3.5*cm,"severity":2*cm,"description":5.5*cm}

            det_data = [[hdrs.get(c,c) for c in cols]]
            for _, row in sub.iterrows():
                det_data.append([
                    str(row[c])[:45] if c == "description" else str(row[c])
                    for c in cols])

            sev_idx = cols.index("severity") if "severity" in cols else -1
            sev_bg_map = {
                "Kritik":"#fef2f2","Yüksek":"#fff7ed",
                "Orta":"#fefce8","Düşük":"#f0fdf4",
            }
            row_styles = [
                ("BACKGROUND",(0,0),(-1,0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0,0),(-1,0), colors.white),
                ("FONTNAME",  (0,0),(-1,0), "Helvetica-Bold"),
                ("FONTSIZE",  (0,0),(-1,-1), 7.5),
                ("GRID",(0,0),(-1,-1),0.3, colors.HexColor("#e2e8f0")),
                ("VALIGN",(0,0),(-1,-1),"TOP"),
                ("TOPPADDING",(0,0),(-1,-1),4),
                ("BOTTOMPADDING",(0,0),(-1,-1),4),
                ("LEFTPADDING",(0,0),(-1,-1),5),
                ("ROWBACKGROUNDS",(0,1),(-1,-1),
                 [colors.HexColor("#f8fafc"), colors.white]),
            ]
            if sev_idx >= 0:
                for ri, row in enumerate(det_data[1:], start=1):
                    bg = sev_bg_map.get(row[sev_idx])
                    if bg:
                        row_styles.append(
                            ("BACKGROUND",
                             (sev_idx,ri),(sev_idx,ri),
                             colors.HexColor(bg)))

            det_t = Table(det_data, colWidths=[cw.get(c,3*cm) for c in cols],
                          repeatRows=1)
            det_t.setStyle(TableStyle(row_styles))
            story.append(det_t)

        # Footer
        story += [
            Spacer(1,0.5*cm),
            HRFlowable(width="100%",thickness=0.5,
                       color=colors.HexColor("#cbd5e1")),
            Paragraph(
                f"AI Cyber Sentinel v2.0 — SAÜ YBS  |  {self._generated_at}",
                foot_s),
        ]

        doc.build(story)
        return buf.getvalue()

    # ═══════════════════════════════════════════════════════════
    # Excel
    # ═══════════════════════════════════════════════════════════

    def build_excel(
        self,
        alert_df: pd.DataFrame,
        summary:  dict,
        daily_df: pd.DataFrame | None = None,
        days:     int = 30,
    ) -> bytes:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
        from openpyxl.utils import get_column_letter

        C_HDR  = "1E293B"
        C_SUB  = "334155"
        C_LITE = "F8FAFC"

        def hf(sz=11): return Font(name="Arial", bold=True, color="FFFFFF", size=sz)
        def bf(sz=9):  return Font(name="Arial", size=sz)
        def fl(c):     return PatternFill("solid", fgColor=c)
        def bdr():
            s = Side(style="thin", color="E2E8F0")
            return Border(left=s, right=s, top=s, bottom=s)
        def ca(): return Alignment(horizontal="center", vertical="center", wrap_text=True)
        def la(): return Alignment(horizontal="left",   vertical="center", wrap_text=True)

        wb = Workbook()

        # ── Sekme 1: Özet ─────────────────────────────────────
        ws1 = wb.active
        ws1.title = "Özet"
        ws1.sheet_view.showGridLines = False

        for col, w in zip("ABCDE", [22,18,18,18,18]):
            ws1.column_dimensions[col].width = w

        ws1.merge_cells("A1:E1")
        ws1["A1"] = f"AI Cyber Sentinel — Güvenlik Raporu (Son {days} Gün)"
        ws1["A1"].font = Font(name="Arial", bold=True, size=16, color="FFFFFF")
        ws1["A1"].fill = fl(C_HDR)
        ws1["A1"].alignment = ca()
        ws1.row_dimensions[1].height = 36

        ws1.merge_cells("A2:E2")
        ws1["A2"] = f"Oluşturulma: {self._generated_at}  |  SAÜ YBS"
        ws1["A2"].font = Font(name="Arial", size=9, color="64748B")
        ws1["A2"].alignment = ca()

        metric_colors = ["3B82F6","EF4444","F97316","8B5CF6"]
        metric_vals   = [
            ("Toplam Uyarı",  summary.get("total_alerts", 0) or 0),
            ("Kritik",        summary.get("critical",     0) or 0),
            ("Yüksek",        summary.get("high",         0) or 0),
            ("Benzersiz IP",  summary.get("unique_ips",   0) or 0),
        ]
        for ci, ((label, val), mc) in enumerate(zip(metric_vals, metric_colors), start=1):
            col = get_column_letter(ci)
            ws1[f"{col}4"] = label
            ws1[f"{col}4"].font = Font(name="Arial", size=8, color="64748B")
            ws1[f"{col}4"].alignment = ca()
            ws1[f"{col}5"] = val
            ws1[f"{col}5"].font = Font(name="Arial", bold=True, size=20, color=mc)
            ws1[f"{col}5"].fill = fl(C_LITE)
            ws1[f"{col}5"].alignment = ca()
        ws1.row_dimensions[5].height = 36

        # Şiddet dağılımı
        ws1["A7"] = "Şiddet Dağılımı"
        ws1["A7"].font = hf(11)
        ws1["A7"].fill = fl(C_HDR)
        ws1.merge_cells("A7:C7")

        for ci, h in enumerate(["Şiddet","Uyarı Sayısı","Oran (%)"], start=1):
            c = ws1.cell(row=8, column=ci, value=h)
            c.font = hf(9); c.fill = fl(C_SUB); c.alignment = ca(); c.border = bdr()

        r = 9
        if not alert_df.empty and "severity" in alert_df.columns:
            for sev, cnt in alert_df["severity"].value_counts().items():
                pct = round(100*cnt/len(alert_df), 1)
                bg  = _SEV_BG.get(str(sev), C_LITE)
                tc  = _SEV_TXT.get(str(sev), "000000")
                for ci, val in enumerate(
                    [_SEV_TR.get(str(sev),str(sev)), cnt, pct], start=1
                ):
                    c = ws1.cell(row=r, column=ci, value=val)
                    c.fill = fl(bg)
                    c.font = Font(name="Arial", size=9, color=tc)
                    c.alignment = ca(); c.border = bdr()
                r += 1

        # En aktif saldırganlar
        if not alert_df.empty and "source_ip" in alert_df.columns:
            ws1.cell(row=r+2, column=1, value="En Aktif Saldırganlar (Top 10)").font = hf(11)
            ws1.cell(row=r+2, column=1).fill = fl(C_HDR)
            ws1.merge_cells(f"A{r+2}:D{r+2}")

            for ci, h in enumerate(["IP Adresi","Uyarı Sayısı","Ülke","ISP"], start=1):
                c = ws1.cell(row=r+3, column=ci, value=h)
                c.font = hf(9); c.fill = fl(C_SUB); c.alignment = ca(); c.border = bdr()

            for i, (ip, cnt) in enumerate(
                alert_df.groupby("source_ip").size().nlargest(10).items()
            ):
                country = (alert_df[alert_df["source_ip"]==ip]["threat_country"].iloc[0]
                           if "threat_country" in alert_df.columns else "")
                isp     = (alert_df[alert_df["source_ip"]==ip]["threat_isp"].iloc[0]
                           if "threat_isp" in alert_df.columns else "")
                bg = C_LITE if i%2==0 else "FFFFFF"
                for ci, val in enumerate([ip, cnt, country, isp], start=1):
                    c = ws1.cell(row=r+4+i, column=ci, value=str(val)[:40])
                    c.fill=fl(bg); c.font=bf(); c.alignment=la(); c.border=bdr()

        # ── Sekme 2: Uyarılar ─────────────────────────────────
        ws2 = wb.create_sheet("Uyarılar")
        ws2.sheet_view.showGridLines = False

        alert_cols = {
            "timestamp":      ("Tarih/Saat",    18),
            "source_ip":      ("Kaynak IP",      16),
            "attack_type":    ("Saldırı Türü",   22),
            "severity":       ("Şiddet",         12),
            "description":    ("Açıklama",       40),
            "threat_country": ("Ülke",           12),
            "threat_isp":     ("ISP",            22),
            "threat_score":   ("Tehdit Skoru",   14),
            "log_source":     ("Kaynak",         12),
        }
        vis = [c for c in alert_cols if c in (alert_df.columns if not alert_df.empty else [])]

        for ci, col in enumerate(vis, start=1):
            label, width = alert_cols[col]
            ws2.column_dimensions[get_column_letter(ci)].width = width
            c = ws2.cell(row=1, column=ci, value=label)
            c.font=hf(); c.fill=fl(C_HDR); c.alignment=ca(); c.border=bdr()
        ws2.row_dimensions[1].height = 24
        ws2.freeze_panes = "A2"

        if not alert_df.empty:
            for ri, (_, row) in enumerate(alert_df.iterrows(), start=2):
                sev = str(row.get("severity",""))
                bg  = _SEV_BG.get(sev, C_LITE) if ri%2==0 else "FFFFFF"
                tc  = _SEV_TXT.get(sev,"000000")
                for ci, col in enumerate(vis, start=1):
                    val = row.get(col,"")
                    if col=="timestamp":   val = str(val)[:16]
                    elif col=="severity":  val = _SEV_TR.get(str(val),str(val))
                    elif col=="description": val = str(val)[:80]
                    else:                  val = str(val)[:50] if val else ""
                    c = ws2.cell(row=ri, column=ci, value=val)
                    c.fill=fl(bg)
                    c.font=Font(name="Arial", size=8,
                                color=tc if col=="severity" else "000000")
                    c.alignment=la(); c.border=bdr()

        # ── Sekme 3: İstatistik ───────────────────────────────
        ws3 = wb.create_sheet("İstatistik")
        ws3.sheet_view.showGridLines = False
        ws3.merge_cells("A1:G1")
        ws3["A1"] = "Günlük İstatistikler"
        ws3["A1"].font = hf(13); ws3["A1"].fill = fl(C_HDR)
        ws3.row_dimensions[1].height = 28

        stat_hdrs = ["Tarih","Toplam","Kritik","Yüksek","Orta","Düşük","Benzersiz IP"]
        for ci, h in enumerate(stat_hdrs, start=1):
            c = ws3.cell(row=2, column=ci, value=h)
            c.font=hf(9); c.fill=fl(C_SUB); c.alignment=ca(); c.border=bdr()
            ws3.column_dimensions[get_column_letter(ci)].width = 14
        ws3.freeze_panes = "A3"

        if daily_df is not None and not daily_df.empty:
            for ri, (_, row) in enumerate(daily_df.iterrows(), start=3):
                bg = C_LITE if ri%2==0 else "FFFFFF"
                for ci, col in enumerate(
                    ["date","total_alerts","critical","high","medium","low","unique_ips"],
                    start=1
                ):
                    c = ws3.cell(row=ri, column=ci, value=row.get(col,0))
                    c.fill=fl(bg); c.font=bf(); c.alignment=ca(); c.border=bdr()

        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()


# ─────────────────────────────────────────────────────────────
# Hızlı Test
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s | %(name)s | %(message)s")
    test_df = pd.DataFrame([
        {"timestamp":"2026-03-05 08:04:16","source_ip":"198.51.100.77",
         "attack_type":"SQL Injection","severity":"critical",
         "description":"UNION SELECT saldırısı","threat_country":"NL",
         "threat_isp":"DigitalOcean","threat_score":95,"log_source":"weblog"},
        {"timestamp":"2026-03-06 10:22:00","source_ip":"91.210.45.33",
         "attack_type":"Directory Scan","severity":"high",
         "description":"Nikto tarayıcı","threat_country":"RU",
         "threat_isp":"IRBIS","threat_score":72,"log_source":"weblog"},
    ])
    summary = {"total_alerts":2,"critical":1,"high":1,"unique_ips":2}
    gen = ReportGenerator()
    Path("data").mkdir(exist_ok=True)
    Path("data/test_report.pdf").write_bytes(
        gen.build_pdf(test_df, summary, days=30))
    Path("data/test_report.xlsx").write_bytes(
        gen.build_excel(test_df, summary, days=30))
    print("✅ data/test_report.pdf")
    print("✅ data/test_report.xlsx")
