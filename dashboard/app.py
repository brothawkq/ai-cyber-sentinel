"""
dashboard/app.py — AI Cyber Sentinel v2.0 (2 Katmanlı)
════════════════════════════════════════════════════════
Mevcut 3 sekme korundu. Eklenen:
  - Sidebar: İzlemeyi Başlat toggle (LayeredMonitor)
  - Sekme 4: Canlı Ağ İzleme (Katman 1 & 2 durumu + snapshot + olay akışı)
"""

import sys
import logging
from pathlib import Path
from datetime import datetime

import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.log_parser       import LogParser
from core.detection_engine import DetectionEngine
from core.system_monitor   import get_or_create_monitor
from config import LOG_FILE, DASHBOARD_REFRESH_SEC
from dashboard.auth import require_login

logging.basicConfig(level=logging.WARNING)

st.set_page_config(
    page_title="AI Cyber Sentinel",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
.alert-critical { border-left:4px solid #ff3a5c; padding:10px 14px; border-radius:4px; margin:4px 0; font-size:13px; }
.alert-high     { border-left:4px solid #ffaa00; padding:10px 14px; border-radius:4px; margin:4px 0; font-size:13px; }
.alert-medium   { border-left:4px solid #0099ff; padding:10px 14px; border-radius:4px; margin:4px 0; font-size:13px; }
.alert-low      { border-left:4px solid #00cc66; padding:10px 14px; border-radius:4px; margin:4px 0; font-size:13px; }
.layer-badge    { display:inline-block; padding:2px 10px; border-radius:12px; font-size:11px; font-weight:700; margin:2px; }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────
# Session State
# ─────────────────────────────────────────────────────────────

def _init():
    for k, v in {
        "monitor_running": False,
        "layered_monitor": None,
        "live_net":        [],
        "live_web":        [],
        "live_total":      0,
    }.items():
        if k not in st.session_state:
            st.session_state[k] = v


# ─────────────────────────────────────────────────────────────
# Log Analizi
# ─────────────────────────────────────────────────────────────

@st.cache_data(ttl=DASHBOARD_REFRESH_SEC)
def load_and_analyze(log_path: str):
    raw_df = LogParser(log_path).parse()
    if raw_df.empty:
        return pd.DataFrame(), pd.DataFrame()
    return raw_df, DetectionEngine().analyze(raw_df)


def severity_badge(severity: str) -> str:
    cfg = {
        "critical": ("🔴", "#ff3a5c", "#1a0a0d"),
        "high":     ("🟠", "#ffaa00", "#1a1200"),
        "medium":   ("🟡", "#0099ff", "#0a1520"),
        "low":      ("🟢", "#00cc66", "#0a1a10"),
    }
    icon, color, bg = cfg.get(severity, ("⚪", "#888", "#111"))
    return (f'<span style="background:{bg};color:{color};border:1px solid {color}44;'
            f'padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600;">'
            f'{icon} {severity.upper()}</span>')

PLOT_THEME = dict(
    paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
    font=dict(size=11), margin=dict(l=16, r=16, t=32, b=16),
)


# ─────────────────────────────────────────────────────────────
# Sidebar
# ─────────────────────────────────────────────────────────────

def render_sidebar(raw_df, alert_df) -> dict:
    with st.sidebar:
        st.markdown("## 🛡️ AI Cyber Sentinel")
        st.markdown("---")

        st.markdown("**▸ LOG DOSYASI**")
        log_path = st.text_input("Dosya yolu", value=str(LOG_FILE),
                                 label_visibility="collapsed")
        if st.button("🔄 Yeniden Analiz Et", use_container_width=True):
            st.cache_data.clear(); st.rerun()

        st.markdown("---")

        # ── Canlı İzleme Toggle ───────────────────────────────
        st.markdown("**▸ CANLI İZLEME**")
        watch_on = st.toggle(
            "İzlemeyi Başlat",
            value=st.session_state["monitor_running"],
            help="Nginx/Apache log varsa web izleme, yoksa ağ izleme otomatik devreye girer.",
        )

        if watch_on and not st.session_state["monitor_running"]:
            monitor = get_or_create_monitor(st.session_state)
            monitor.start()
            st.session_state["monitor_running"] = True
            s = monitor.get_status()
            if s.get("layer1_active"):
                st.success("✅ Katman 1 aktif (Ağ)")
            if s.get("layer2_active"):
                st.success(f"✅ Katman 2 aktif ({s.get('web_log','')})")
            if not s.get("layer1_active") and not s.get("layer2_active"):
                st.error("❌ Hiçbir katman başlatılamadı")

        elif not watch_on and st.session_state["monitor_running"]:
            m = st.session_state.get("layered_monitor")
            if m: m.stop()
            st.session_state.update({
                "monitor_running": False,
                "layered_monitor": None,
                "live_net": [], "live_web": [], "live_total": 0,
            })

        if st.session_state["monitor_running"]:
            m = st.session_state.get("layered_monitor")
            if m:
                s = m.get_status()
                c1, c2 = st.columns(2)
                c1.metric("Ağ",  "🟢" if s.get("layer1_running") else "⚫")
                c2.metric("Web", "🟢" if s.get("layer2_running") else "⚫")
            st.caption(f"Toplam olay: {st.session_state.get('live_total',0)}")

        st.markdown("---")

        st.markdown("**▸ FİLTRELER**")
        sev_f = st.multiselect("Şiddet",
            options=["critical","high","medium","low"],
            default=["critical","high","medium","low"])
        atk_opts = sorted(alert_df["attack_type"].unique()) if not alert_df.empty else []
        atk_f = st.multiselect("Saldırı Türü", options=atk_opts, default=atk_opts)

        st.markdown("---")
        st.markdown("**▸ LOG ÖZET**")
        if not raw_df.empty:
            st.metric("Toplam Kayıt",   len(raw_df))
            st.metric("Benzersiz IP",   raw_df["ip"].nunique())
            st.metric("Hata (4xx/5xx)", int(raw_df["is_error"].sum()))

        st.markdown("---")
        st.caption("AI Cyber Sentinel v2.0\nSAÜ YBS Siber Güvenlik Projesi")

    return {"log_path": log_path, "severity": sev_f, "attack_types": atk_f}


# ─────────────────────────────────────────────────────────────
# Sekme 1: Genel Bakış
# ─────────────────────────────────────────────────────────────

def render_metrics(raw_df, alert_df):
    total  = len(raw_df)
    alerts = len(alert_df) if not alert_df.empty else 0
    crit   = int((alert_df["severity"] == "critical").sum()) if not alert_df.empty else 0
    ips    = int(alert_df["source_ip"].nunique())            if not alert_df.empty else 0
    score  = min(100, crit * 20 + ips * 5)
    c1,c2,c3,c4,c5 = st.columns(5)
    c1.metric("📄 Toplam Log",   f"{total:,}")
    c2.metric("🚨 Toplam Uyarı", alerts,
              delta=f"+{alerts}" if alerts else None, delta_color="inverse")
    c3.metric("🔴 Kritik",       crit, delta_color="inverse")
    c4.metric("🌐 Saldırgan IP", ips)
    c5.metric("⚠️ Tehdit Skoru", f"{score}/100")


def render_charts(alert_df, raw_df):
    cl, cr = st.columns(2, gap="medium")
    with cl:
        st.markdown("#### 🍩 Saldırı Türü Dağılımı")
        if not alert_df.empty:
            cnt = alert_df["attack_type"].value_counts().reset_index()
            cnt.columns = ["attack_type","count"]
            fig = px.pie(cnt, names="attack_type", values="count", hole=0.55,
                         color_discrete_sequence=["#ff3a5c","#ffaa00","#0099ff",
                                                  "#00cc66","#aa44ff","#ff6644"])
            fig.update_traces(textposition="outside", textinfo="label+percent",
                              textfont_size=10)
            fig.update_layout(**PLOT_THEME, showlegend=False)
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("Tespit edilen saldırı yok.")
    with cr:
        st.markdown("#### 🌐 IP Bazlı Saldırı Sayısı")
        if not alert_df.empty:
            ip_c = (alert_df.groupby("source_ip").size()
                    .reset_index(name="count")
                    .sort_values("count", ascending=True).tail(10))
            fig = px.bar(ip_c, x="count", y="source_ip", orientation="h",
                         color="count",
                         color_continuous_scale=["#0a2a40","#0099ff","#ff3a5c"],
                         text="count")
            fig.update_traces(textposition="outside", textfont_size=10)
            fig.update_layout(**PLOT_THEME, coloraxis_showscale=False,
                              xaxis_title="Olay Sayısı", yaxis_title="")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("Tespit edilen saldırı yok.")

    st.markdown("#### 📈 Zaman İçinde İstek Yoğunluğu")
    if not raw_df.empty and "timestamp" in raw_df.columns:
        ts = raw_df.copy()
        ts["minute"] = ts["timestamp"].dt.floor("1min")
        tsg = ts.groupby("minute").size().reset_index(name="count")
        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=tsg["minute"], y=tsg["count"], mode="lines+markers",
            line=dict(color="#0099ff", width=2), fill="tozeroy",
            fillcolor="rgba(0,153,255,0.08)", name="İstek/dk",
        ))
        if not alert_df.empty:
            a = alert_df.copy()
            a["minute"] = a["timestamp"].dt.floor("1min")
            ag = a.groupby("minute").size().reset_index(name="count")
            fig.add_trace(go.Scatter(
                x=ag["minute"], y=ag["count"], mode="markers",
                marker=dict(color="#ff3a5c", size=10, symbol="x"),
                name="Saldırı",
            ))
        fig.update_layout(**PLOT_THEME, xaxis_title="Zaman", yaxis_title="İstek",
                          legend=dict(orientation="h", yanchor="bottom", y=1.02))
        st.plotly_chart(fig, use_container_width=True)


# ─────────────────────────────────────────────────────────────
# Sekme 2: Uyarılar & Loglar
# ─────────────────────────────────────────────────────────────

def render_alerts(alert_df):
    st.markdown("#### 🚨 Tespit Edilen Olaylar")
    if alert_df.empty:
        st.success("✅ Şüpheli etkinlik tespit edilmedi."); return
    sev_ord = {"critical":0,"high":1,"medium":2,"low":3}
    df = alert_df.copy()
    df["_o"] = df["severity"].map(sev_ord).fillna(9)
    df = df.sort_values(["_o","timestamp"], ascending=[True,False])
    for _, row in df.iterrows():
        ts = row["timestamp"].strftime("%H:%M:%S") if pd.notna(row["timestamp"]) else "-"
        st.markdown(f"""
        <div class="alert-{row['severity']}">
            <strong>{row['attack_type']}</strong> &nbsp;|&nbsp;
            {row['source_ip']} &nbsp;|&nbsp; {ts}
            &nbsp;&nbsp;{severity_badge(row['severity'])}
            <br><span style="opacity:.75;font-size:12px;">{row['description']}</span>
            <br><span style="opacity:.5;font-size:11px;word-break:break-all;">
                📌 {row['evidence'][:100]}</span>
        </div>""", unsafe_allow_html=True)


def render_raw_table(alert_df):
    st.markdown("#### 📋 Detaylı Uyarı Tablosu")
    if alert_df.empty:
        st.info("Gösterilecek uyarı yok."); return
    cols = {"timestamp":"Zaman","source_ip":"Kaynak IP",
            "attack_type":"Saldırı Türü","severity":"Şiddet",
            "rule_id":"Kural","description":"Açıklama"}
    av = [c for c in cols if c in alert_df.columns]
    st.dataframe(
        alert_df[av].rename(columns=cols),
        use_container_width=True, hide_index=True,
        column_config={
            "Zaman":  st.column_config.DatetimeColumn(format="DD/MM/YYYY HH:mm:ss"),
            "Şiddet": st.column_config.TextColumn(width="small"),
        },
    )
    st.download_button("⬇️ CSV İndir",
                       data=alert_df.to_csv(index=False).encode(),
                       file_name="alerts.csv", mime="text/csv")


# ─────────────────────────────────────────────────────────────
# Sekme 4: Canlı Ağ İzleme (YENİ)
# ─────────────────────────────────────────────────────────────

def render_history_tab() -> None:
    """
    Sekme 5 — Geçmiş & İstatistik
    SQLite'tan geçmiş uyarıları gösterir.
    """
    import plotly.express as px

    st.markdown("#### 🗄️ Geçmiş Uyarılar ve İstatistikler")

    try:
        from core.database import get_db
        db = get_db()
    except Exception as e:
        st.error(f"Veritabanı başlatılamadı: {e}")
        return

    summary = db.get_summary()
    total   = summary.get("total_alerts", 0) or 0

    if total == 0:
        st.info(
            "📭 Henüz geçmiş kayıt yok.\n\n"
            "İzleme aktif olduğunda tespit edilen uyarılar buraya kaydedilir."
        )
        st.caption(f"💾 DB dosyası: `data/sentinel.db` — {db.db_size_mb()} MB")
        return

    # ── Özet Metrikler ────────────────────────────────────────
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Toplam Uyarı",  f"{total:,}")
    c2.metric("Kritik",        f"{summary.get('critical', 0) or 0:,}")
    c3.metric("Benzersiz IP",  f"{summary.get('unique_ips', 0) or 0:,}")
    c4.metric("DB Boyutu",     f"{db.db_size_mb()} MB")

    first = summary.get("first_alert", "—")
    last  = summary.get("last_alert",  "—")
    st.caption(f"🕐 İlk kayıt: **{str(first)[:16]}** · Son kayıt: **{str(last)[:16]}**")
    st.markdown("---")

    # ── Filtreler ─────────────────────────────────────────────
    col_f1, col_f2, col_f3 = st.columns(3)
    with col_f1:
        days_sel = st.selectbox(
            "Dönem", [7, 14, 30, 60, 90], index=2, key="hist_days",
            format_func=lambda x: f"Son {x} gün"
        )
    with col_f2:
        sev_sel = st.multiselect(
            "Şiddet", ["critical", "high", "medium", "low"],
            default=[], key="hist_sev"
        )
    with col_f3:
        ip_sel = st.text_input(
            "IP Filtrele", placeholder="örn: 198.51.100.77", key="hist_ip"
        )
    st.markdown("---")

    # ── Günlük Trend Grafiği ──────────────────────────────────
    trends = db.get_attack_trends(days=days_sel)
    if not trends.empty:
        st.markdown("##### 📈 Günlük Saldırı Trendi")
        fig = px.bar(
            trends, x="date", y="count", color="attack_type",
            labels={"date": "Tarih", "count": "Uyarı Sayısı", "attack_type": "Saldırı Türü"},
            color_discrete_sequence=px.colors.qualitative.Set2,
        )
        fig.update_layout(
            plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
            font_color="#fafafa", height=320,
            xaxis=dict(showgrid=False),
            yaxis=dict(gridcolor="rgba(255,255,255,0.1)"),
        )
        st.plotly_chart(fig, use_container_width=True)

    # ── Şiddet Pasta + En Aktif Saldırganlar ─────────────────
    col_pie, col_top = st.columns([1, 2], gap="large")

    with col_pie:
        daily = db.get_daily_stats(days=days_sel)
        if not daily.empty:
            st.markdown("##### 🎯 Şiddet Dağılımı")
            sev_totals = {
                "Kritik": int(daily["critical"].sum()),
                "Yüksek": int(daily["high"].sum()),
                "Orta":   int(daily["medium"].sum()),
                "Düşük":  int(daily["low"].sum()),
            }
            sev_totals = {k: v for k, v in sev_totals.items() if v > 0}
            if sev_totals:
                fig2 = px.pie(
                    names=list(sev_totals.keys()),
                    values=list(sev_totals.values()),
                    color=list(sev_totals.keys()),
                    color_discrete_map={
                        "Kritik": "#ef4444", "Yüksek": "#f97316",
                        "Orta": "#eab308",   "Düşük":  "#22c55e",
                    },
                    hole=0.4,
                )
                fig2.update_layout(
                    plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                    font_color="#fafafa", height=280,
                    margin=dict(t=10, b=10),
                )
                st.plotly_chart(fig2, use_container_width=True)

    with col_top:
        attackers = db.get_top_attackers(days=days_sel, limit=8)
        if not attackers.empty:
            st.markdown("##### 👾 En Aktif Saldırganlar")
            disp = attackers[[
                "source_ip", "total_alerts", "critical_count",
                "country", "isp", "last_seen"
            ]].copy()
            disp.columns = ["IP", "Uyarı", "Kritik", "Ülke", "ISP", "Son Görülme"]
            disp["Son Görülme"] = disp["Son Görülme"].astype(str).str[:16]
            disp["ISP"]  = disp["ISP"].fillna("").str[:25]
            disp["Ülke"] = disp["Ülke"].fillna("")
            st.dataframe(disp, use_container_width=True, hide_index=True)

    st.markdown("---")

    # ── Geçmiş Uyarı Tablosu ─────────────────────────────────
    st.markdown("##### 📋 Geçmiş Uyarılar")
    hist_df = db.get_alerts(
        days      = days_sel,
        severity  = sev_sel if sev_sel else None,
        source_ip = ip_sel.strip() if ip_sel.strip() else None,
        limit     = 500,
    )

    if hist_df.empty:
        st.info("Bu kriterlere uyan kayıt bulunamadı.")
    else:
        st.caption(f"{len(hist_df)} kayıt gösteriliyor (maks 500)")
        cols_show = [c for c in [
            "timestamp", "source_ip", "attack_type", "severity",
            "description", "threat_badge", "log_source"
        ] if c in hist_df.columns]
        disp2 = hist_df[cols_show].copy()
        disp2["timestamp"] = disp2["timestamp"].astype(str).str[:16]

        def _color_sev(val):
            colors = {
                "critical": "#7f1d1d", "high":   "#7c2d12",
                "medium":   "#713f12", "low":    "#14532d",
            }
            return f"background-color:{colors.get(str(val), '')}"

        styled = disp2.style.map(_color_sev, subset=["severity"])
        st.dataframe(styled, use_container_width=True, hide_index=True)

    # ── Rapor İndir ───────────────────────────────────────────
    st.markdown("---")
    st.markdown("##### 📥 Rapor İndir")
    rc1, rc2 = st.columns(2)
    report_df = hist_df if not hist_df.empty else pd.DataFrame()

    with rc1:
        if st.button("📄 PDF Rapor Oluştur", use_container_width=True,
                     disabled=report_df.empty):
            try:
                from core.reporter import ReportGenerator
                with st.spinner("PDF oluşturuluyor..."):
                    pdf_bytes = ReportGenerator().build_pdf(
                        report_df, summary, days=days_sel
                    )
                fname = f"sentinel_rapor_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf"
                st.download_button(
                    "⬇️ PDF İndir", data=pdf_bytes,
                    file_name=fname, mime="application/pdf",
                    use_container_width=True, type="primary",
                )
            except Exception as e:
                st.error(f"PDF hatası: {e}")

    with rc2:
        if st.button("📊 Excel Rapor Oluştur", use_container_width=True,
                     disabled=report_df.empty):
            try:
                from core.reporter import ReportGenerator
                daily_df = db.get_daily_stats(days=days_sel)
                with st.spinner("Excel oluşturuluyor..."):
                    xlsx_bytes = ReportGenerator().build_excel(
                        report_df, summary,
                        daily_df=daily_df if not daily_df.empty else None,
                        days=days_sel,
                    )
                fname = f"sentinel_rapor_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
                st.download_button(
                    "⬇️ Excel İndir", data=xlsx_bytes,
                    file_name=fname,
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    use_container_width=True, type="primary",
                )
            except Exception as e:
                st.error(f"Excel hatası: {e}")

    # ── DB Bakım ─────────────────────────────────────────────
    st.markdown("---")
    with st.expander("🔧 Veritabanı Bakım"):
        st.caption(
            f"📂 Konum: `data/sentinel.db`  |  "
            f"💾 Boyut: {db.db_size_mb()} MB  |  "
            f"📊 Toplam: {total:,} kayıt"
        )
        bc1, bc2 = st.columns(2)
        with bc1:
            keep = st.selectbox(
                "Temizleme eşiği", [30, 60, 90, 180], index=2,
                format_func=lambda x: f"{x} günden eskisini sil"
            )
            if st.button("🗑️ Eski Kayıtları Temizle", type="secondary"):
                deleted = db.cleanup_old_records(keep_days=keep)
                st.success(f"✅ {deleted} kayıt silindi.") if deleted else st.info("Silinecek eski kayıt yok.")
        with bc2:
            st.markdown("**Manuel Yedek Al**")
            st.code("cp data/sentinel.db data/sentinel_backup.db")


def render_network_tab():
    monitor = st.session_state.get("layered_monitor")

    # ── Durum Paneli ─────────────────────────────────────────
    st.markdown("#### 🔌 Katman Durumu")
    if not st.session_state.get("monitor_running"):
        st.info("İzleme başlatılmadı. Sidebar'daki **'İzlemeyi Başlat'** toggle'ını aç.")
        st.markdown("""
        **Sistem otomatik olarak karar verir:**
        - Nginx veya Apache log dosyası bulunursa → **Katman 2** (web saldırısı tespiti)
        - Bulunmazsa → **Katman 1** (ağ bağlantısı, port, process izleme)
        - İkisi de varsa → **Paralel çalışır**
        """)
        return

    if not monitor:
        st.warning("Monitor yükleniyor..."); return

    status = monitor.get_status()

    # Katman durum kartları
    c1, c2, c3, c4 = st.columns(4)
    for col, label, key, desc in [
        (c1, "Katman 1", "layer1_running", "Ağ İzleme"),
        (c2, "Katman 2", "layer2_running", "Web Log"),
    ]:
        running = status.get(key, False)
        color   = "#00cc66" if running else "#555"
        icon    = "🟢" if running else "⚫"
        col.markdown(
            f'<div style="border:1px solid {color};border-radius:8px;'
            f'padding:12px;text-align:center">'
            f'<div style="color:{color};font-size:24px">{icon}</div>'
            f'<div style="font-size:12px;margin-top:4px">'
            f'<strong>{label}</strong><br>{desc}</div></div>',
            unsafe_allow_html=True,
        )

    c3.metric("OS", status.get("os","?"))
    c4.metric("Toplam Olay", st.session_state.get("live_total", 0))

    if status.get("web_log"):
        st.caption(f"📄 Web log: `{status['web_log']}`")

    st.markdown("---")

    # ── Anlık Ağ Snapshot (Katman 1 aktifse) ─────────────────
    if status.get("layer1_running"):
        st.markdown("#### 📡 Anlık Ağ Durumu")
        if st.button("🔄 Snapshot Yenile"):
            st.rerun()

        snap = monitor.get_network_snapshot()

        if snap.get("error"):
            st.warning(f"⚠️ {snap['error']}")
        elif snap:
            m1,m2,m3,m4 = st.columns(4)
            m1.metric("Toplam Bağlantı", snap.get("total_connections", 0))
            m2.metric("Dış Bağlantı",    len(snap.get("active_connections", [])))
            m3.metric("Gönderilen",       f"{snap.get('bytes_sent_mb',0)} MB")
            m4.metric("Alınan",           f"{snap.get('bytes_recv_mb',0)} MB")

            cp, cc = st.columns(2, gap="medium")

            with cp:
                st.markdown("**🔓 Açık Portlar (LISTEN)**")
                ports = snap.get("open_ports", [])
                if ports:
                    st.dataframe(
                        pd.DataFrame(ports),
                        use_container_width=True, hide_index=True,
                        column_config={
                            "port":     st.column_config.NumberColumn("Port",    width="small"),
                            "service":  st.column_config.TextColumn("Servis"),
                            "severity": st.column_config.TextColumn("Risk",     width="small"),
                            "process":  st.column_config.TextColumn("Process"),
                        },
                    )
                else:
                    st.info("Açık port yok.")

            with cc:
                st.markdown("**🌐 Aktif Dış Bağlantılar**")
                conns_data = snap.get("active_connections", [])
                if conns_data:
                    st.dataframe(
                        pd.DataFrame(conns_data),
                        use_container_width=True, hide_index=True,
                        column_config={
                            "process":     st.column_config.TextColumn("Process"),
                            "remote_ip":   st.column_config.TextColumn("Uzak IP"),
                            "remote_port": st.column_config.NumberColumn("Port",  width="small"),
                            "status":      st.column_config.TextColumn("Durum",  width="small"),
                        },
                    )
                else:
                    st.info("Aktif dış bağlantı yok.")

        st.markdown("---")

    # ── Canlı Olay Akışı ─────────────────────────────────────
    st.markdown("#### ⚡ Canlı Olay Akışı")

    net_evs = st.session_state.get("live_net", [])
    web_evs = st.session_state.get("live_web", [])
    all_evs = sorted(
        net_evs + web_evs,
        key=lambda x: x.get("received_at",""),
        reverse=True,
    )[:50]

    if not all_evs:
        st.caption("Henüz olay yok. Yeni olaylar burada görünecek...")
        return

    for ev in all_evs:
        sev    = ev.get("severity", "low")
        source = ev.get("source",   "network")
        bc     = "#0099ff" if source == "network" else "#aa44ff"
        bl     = "🔌 AĞ"  if source == "network" else "🌐 WEB"
        st.markdown(f"""
        <div class="alert-{sev}">
            <span class="layer-badge"
                  style="background:{bc}22;color:{bc};border:1px solid {bc}44">
                {bl}</span>
            <strong>{ev.get('attack_type','?')}</strong>
            &nbsp;|&nbsp;<code>{ev.get('source_ip','?')}</code>
            &nbsp;|&nbsp;{ev.get('received_at','')}
            &nbsp;&nbsp;{severity_badge(sev)}
            <br><span style="opacity:.75;font-size:12px;">
                {ev.get('description','')[:120]}</span>
        </div>""", unsafe_allow_html=True)




# ─────────────────────────────────────────────────────────────
# Sekme: IP Drilldown
# ─────────────────────────────────────────────────────────────

def render_ip_drilldown_tab() -> None:
    """
    IP Drilldown — Seçili bir IP için tüm geçmiş ve istatistik.
    """
    st.markdown("#### 🔎 IP Detay Analizi")

    try:
        from core.database import get_db
        db = get_db()
    except Exception as e:
        st.error(f"Veritabanı başlatılamadı: {e}")
        return

    attackers = db.get_top_attackers(days=90, limit=50)
    ip_options = sorted(attackers["source_ip"].tolist()) if not attackers.empty else []

    col_sel, col_days = st.columns([2, 1])
    with col_sel:
        manual_ip = st.text_input(
            "IP Adresi Gir", placeholder="örn: 192.168.1.100",
            key="drilldown_ip_input"
        )
    with col_days:
        drill_days = st.selectbox(
            "Dönem", [7, 14, 30, 60, 90], index=2,
            key="drilldown_days", format_func=lambda x: f"Son {x} gün"
        )

    selected_ip = manual_ip.strip() if manual_ip.strip() else None

    if not selected_ip and ip_options:
        selected_ip = st.selectbox(
            "Veya listeden seç (son 90 gün aktif saldırganlar)",
            options=[""] + ip_options, index=0, key="drilldown_ip_select"
        ) or None

    if not selected_ip:
        st.info("Analiz etmek istediğiniz IP adresini girin veya listeden seçin.")
        if ip_options:
            st.caption(f"Son 90 günde {len(ip_options)} farklı saldırgan IP kayıtlı.")
        return

    # ── IP Detayları ─────────────────────────────────────────
    st.markdown(f"---")
    st.markdown(f"### `{selected_ip}` — Detaylı Analiz")

    ip_df = db.get_alerts(days=drill_days, source_ip=selected_ip, limit=200)

    if ip_df.empty:
        st.warning(f"Son {drill_days} günde bu IP için kayıt bulunamadı.")
        return

    # Özet metrikler
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Toplam Uyarı",   len(ip_df))
    m2.metric("Kritik Uyarı",   int((ip_df["severity"] == "critical").sum()))
    m3.metric("Farklı Saldırı", ip_df["attack_type"].nunique())
    m4.metric("Son Görülme",    str(ip_df["timestamp"].max())[:16] if not ip_df.empty else "—")

    # Threat intel bilgisi (varsa)
    threat_info = ip_df.iloc[0]
    if threat_info.get("threat_badge") and str(threat_info.get("threat_badge")) not in ["", "nan"]:
        st.info(f"🌐 Threat Intel: {threat_info['threat_badge']}")

    col_a, col_b = st.columns(2)

    with col_a:
        # Saldırı türleri dağılımı
        st.markdown("##### Saldırı Türleri")
        atk_counts = ip_df["attack_type"].value_counts().reset_index()
        atk_counts.columns = ["Saldırı Türü", "Sayı"]
        fig = px.bar(
            atk_counts, x="Sayı", y="Saldırı Türü", orientation="h",
            color="Sayı", color_continuous_scale=["#1e3a5f", "#ff3a5c"],
            text="Sayı",
        )
        fig.update_traces(textposition="outside", textfont_size=10)
        fig.update_layout(**PLOT_THEME, coloraxis_showscale=False,
                          yaxis_title="", xaxis_title="Olay Sayısı", height=250)
        st.plotly_chart(fig, use_container_width=True)

    with col_b:
        # Şiddet dağılımı
        st.markdown("##### Şiddet Dağılımı")
        sev_counts = ip_df["severity"].value_counts().reset_index()
        sev_counts.columns = ["severity", "count"]
        color_map = {"critical": "#ff3a5c", "high": "#ffaa00",
                     "medium": "#0099ff", "low": "#00cc66"}
        fig2 = px.pie(
            sev_counts, names="severity", values="count",
            color="severity", color_discrete_map=color_map, hole=0.45,
        )
        fig2.update_layout(**PLOT_THEME, height=250, showlegend=True)
        st.plotly_chart(fig2, use_container_width=True)

    # Zaman çizelgesi
    st.markdown("##### Saldırı Zaman Çizelgesi")
    ts_df = ip_df.copy()
    ts_df["hour"] = ts_df["timestamp"].dt.floor("1h")
    ts_g = ts_df.groupby(["hour", "severity"]).size().reset_index(name="count")
    if not ts_g.empty:
        fig3 = px.scatter(
            ts_g, x="hour", y="count", color="severity",
            color_discrete_map=color_map, size="count",
            labels={"hour": "Zaman", "count": "Olay Sayısı"},
        )
        fig3.update_layout(**PLOT_THEME, height=200)
        st.plotly_chart(fig3, use_container_width=True)

    # Tüm uyarılar tablosu + Acknowledge butonu
    st.markdown("##### Uyarı Listesi & Durum Yönetimi")
    cols_show = [c for c in [
        "id", "timestamp", "attack_type", "severity",
        "description", "rule_id", "status"
    ] if c in ip_df.columns]
    disp = ip_df[cols_show].copy()
    disp["timestamp"] = disp["timestamp"].astype(str).str[:16]
    st.dataframe(disp, use_container_width=True, hide_index=True)

    # Toplu durum güncelleme
    if "id" in ip_df.columns:
        st.markdown("**Durum Güncelle**")
        uc1, uc2, uc3 = st.columns([2, 1, 1])
        with uc1:
            note = st.text_input("Analist Notu", placeholder="İncelendi, yanlış pozitif değil...",
                                 key="drilldown_note")
        with uc2:
            new_status = st.selectbox("Yeni Durum",
                ["acknowledged", "false_positive", "open"], key="drilldown_status")
        with uc3:
            st.markdown("<br>", unsafe_allow_html=True)
            if st.button("✅ Tümünü Güncelle", key="drilldown_update",
                         use_container_width=True):
                from core.database import get_db as _get_db
                _db = _get_db()
                updated = 0
                for alert_id in ip_df["id"].tolist():
                    if _db.update_alert_status(int(alert_id), new_status, note):
                        updated += 1
                st.success(f"✅ {updated} uyarı güncellendi → {new_status}")
                st.rerun()


# ─────────────────────────────────────────────────────────────
# Sekme: Saldırı Isı Haritası
# ─────────────────────────────────────────────────────────────

def render_heatmap_tab() -> None:
    """
    Saldırı Isı Haritası — Saat × Haftanın Günü saldırı yoğunluğu.
    Hangi saatlerde ve günlerde saldırıların yoğunlaştığını gösterir.
    """
    st.markdown("#### 🔥 Saldırı Isı Haritası")

    try:
        from core.database import get_db
        db = get_db()
    except Exception as e:
        st.error(f"Veritabanı başlatılamadı: {e}")
        return

    col_d, col_s = st.columns([1, 2])
    with col_d:
        hm_days = st.selectbox("Dönem", [7, 14, 30, 60, 90], index=2, key="hm_days",
                               format_func=lambda x: f"Son {x} gün")
    with col_s:
        hm_sev = st.multiselect("Şiddet Filtresi",
            ["critical", "high", "medium", "low"],
            default=["critical", "high"], key="hm_sev")

    hm_df = db.get_heatmap_data(days=hm_days)

    if hm_df.empty:
        st.info("Henüz yeterli veri yok. İzleme aktif olduğunda burada saldırı yoğunluk haritası görünecek.")
        return

    # Severity filter: get raw data if needed
    if hm_sev:
        raw = db.get_alerts(days=hm_days, severity=hm_sev, limit=5000)
        if not raw.empty and "timestamp" in raw.columns:
            raw["hour"]        = raw["timestamp"].dt.hour
            raw["weekday_sun"] = raw["timestamp"].dt.dayofweek.apply(lambda x: (x + 1) % 7)
            raw["weekday"]     = (raw["weekday_sun"] - 1) % 7
            hm_df = raw.groupby(["hour", "weekday"]).size().reset_index(name="count")

    # Build 24×7 pivot matrix
    days_names = ["Pzt", "Sal", "Çar", "Per", "Cum", "Cmt", "Paz"]
    pivot = hm_df.pivot_table(index="weekday", columns="hour", values="count",
                               aggfunc="sum", fill_value=0)
    # Ensure full 24h × 7 day matrix
    for h in range(24):
        if h not in pivot.columns:
            pivot[h] = 0
    for d in range(7):
        if d not in pivot.index:
            pivot.loc[d] = 0
    pivot = pivot.sort_index()[sorted(pivot.columns)]

    fig = go.Figure(data=go.Heatmap(
        z=pivot.values,
        x=[f"{h:02d}:00" for h in range(24)],
        y=[days_names[d] for d in range(7)],
        colorscale=[
            [0.0,  "rgba(15,20,40,1)"],
            [0.25, "rgba(0,50,120,1)"],
            [0.55, "rgba(220,100,0,1)"],
            [1.0,  "rgba(255,30,60,1)"],
        ],
        showscale=True,
        colorbar=dict(title="Saldırı Sayısı", titlefont=dict(size=11)),
        hovertemplate="<b>%{y} %{x}</b><br>Saldırı: %{z}<extra></extra>",
    ))
    fig.update_layout(
        **PLOT_THEME,
        height=350,
        xaxis=dict(title="Saat (UTC)", tickangle=0, tickfont=dict(size=10)),
        yaxis=dict(title="Gün", tickfont=dict(size=11)),
    )
    st.plotly_chart(fig, use_container_width=True)

    # Stats below heatmap
    if not hm_df.empty:
        peak_hour = int(hm_df.loc[hm_df["count"].idxmax(), "hour"])
        peak_day  = int(hm_df.loc[hm_df["count"].idxmax(), "weekday"])
        day_names_full = ["Pazartesi", "Salı", "Çarşamba", "Perşembe",
                          "Cuma", "Cumartesi", "Pazar"]
        st.caption(
            f"🎯 En yoğun zaman: **{day_names_full[peak_day]}** saat **{peak_hour:02d}:00–{peak_hour:02d}:59** · "
            f"Toplam analiz edilen gün: {hm_days}"
        )

# ─────────────────────────────────────────────────────────────
# Ana Akış
# ─────────────────────────────────────────────────────────────

def main():
    require_login()   # Şifre .env'de ayarlanmışsa giriş formu gösterir
    _init()

    st.markdown("# 🛡️ AI Cyber Sentinel")
    st.markdown(
        '<p style="font-size:13px;margin-top:-12px;opacity:0.6;">'
        'Log analizi · Ağ izleme · Saldırı tespiti · SAÜ YBS</p>',
        unsafe_allow_html=True,
    )
    st.markdown("---")

    with st.spinner("🔍 Analiz ediliyor..."):
        try:
            raw_df, alert_df = load_and_analyze(str(LOG_FILE))
        except FileNotFoundError as e:
            st.error(f"❌ {e}"); st.stop()
        except Exception as e:
            st.error(f"❌ {e}"); st.stop()

    filters = render_sidebar(raw_df, alert_df)

    fa = alert_df.copy() if not alert_df.empty else pd.DataFrame()
    if not fa.empty:
        if filters["severity"]:
            fa = fa[fa["severity"].isin(filters["severity"])]
        if filters["attack_types"]:
            fa = fa[fa["attack_type"].isin(filters["attack_types"])]

    render_metrics(raw_df, fa)
    st.markdown("---")

    tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
        "📊 Genel Bakış",
        "🚨 Uyarılar ve Ham Loglar",
        "🤖 AI Analiz",
        "🌐 Canlı Ağ İzleme",
        "🗄️ Geçmiş & İstatistik",
        "🔎 IP Detay",
        "🔥 Saldırı Isı Haritası",
    ])

    with tab1:
        render_charts(fa, raw_df)

    with tab2:
        cl, cr = st.columns(2, gap="large")
        with cl: render_alerts(fa)
        with cr: render_raw_table(fa)

    with tab3:
        st.markdown("#### 🤖 Ollama AI Analizi")
        try:
            from core.ai_analyzer import OllamaAnalyzer
            analyzer  = OllamaAnalyzer()
            available = analyzer.is_available()
        except Exception:
            available = False

        if not available:
            st.warning(
                "Ollama bağlı değil.\n\n"
                "```bash\nbrew install ollama\n"
                "ollama pull llama3\n\n# .env'e ekle:\nOLLAMA_ENABLED=true\n```"
            )
        else:
            st.success("✅ Ollama aktif.")
            ev_in  = st.text_area("Olay / Evidence", height=100)
            atk    = st.selectbox("Saldırı Türü",
                ["SQL Injection","XSS","Path Traversal","LFI",
                 "Brute Force","RCE","SSRF","Ağ Anomalisi","Diğer"])
            if st.button("🔍 Analiz Et", disabled=not ev_in):
                from core.ai_analyzer import AnalysisRequest
                with st.spinner("LLM analiz ediyor..."):
                    r = analyzer.analyze(AnalysisRequest(
                        attack_type=atk, source_ip="manuel",
                        evidence=ev_in, rule_id="MANUEL", severity="high",
                    ))
                if r.success:
                    st.info(r.summary)
                    st.write(f"**Risk:** {r.risk_score}/10")
                    for m in r.mitigations: st.write(f"- {m}")
                else:
                    st.error(r.error)

    with tab4:
        render_network_tab()

    with tab5:
        render_history_tab()

    with tab6:
        render_ip_drilldown_tab()

    with tab7:
        render_heatmap_tab()


if __name__ == "__main__":
    main()