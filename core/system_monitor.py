"""
core/system_monitor.py — Katman Orkestratörü
═════════════════════════════════════════════
Çalışma ortamını otomatik algılar:

  Nginx/Apache log dosyası VAR  → Katman 2 aktif (LogWatcher + DetectionEngine)
  Nginx/Apache log dosyası YOK  → Katman 1 aktif (NetworkMonitor + NetworkML)
  Her ikisi de varsa            → İkisi paralel çalışır

Kullanıcı hiçbir şey seçmez. Sistem otomatik karar verir.
"""

import logging
import platform
from pathlib import Path
from datetime import datetime
from typing import Callable

import pandas as pd

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

logger = logging.getLogger(__name__)


def _macos_net_connections() -> list:
    """
    macOS'ta psutil.net_connections() AccessDenied verir.
    Bu fonksiyon her process'in bağlantılarını ayrı ayrı okur,
    izin hatası verenleri sessizce atlar.
    Sonuç: global net_connections() ile aynı formatta liste.
    """
    import psutil
    conns = []
    for proc in psutil.process_iter(["pid"]):
        try:
            conns.extend(proc.connections(kind="inet"))
        except (psutil.AccessDenied, psutil.NoSuchProcess, PermissionError):
            pass
    return conns

# ── Olası web sunucu log yolları (tüm OS'lar) ────────────────
_WEB_LOG_CANDIDATES = [
    # Linux — Nginx
    "/var/log/nginx/access.log",
    "/var/log/nginx/access.log.1",
    # Linux — Apache
    "/var/log/apache2/access.log",
    "/var/log/httpd/access_log",
    # macOS — Homebrew Nginx
    "/usr/local/var/log/nginx/access.log",
    "/opt/homebrew/var/log/nginx/access.log",
    # macOS — Homebrew Apache
    "/usr/local/var/log/apache2/access_log",
    "/opt/homebrew/var/log/apache2/access_log",
    # Windows — Nginx
    "C:/nginx/logs/access.log",
    "C:/tools/nginx/logs/access.log",
]


class LayeredMonitor:
    """
    İki katmanı yöneten orkestratör.

    callback(events_df, source) formatı:
        events_df : DetectionEvent veya NetworkEvent formatında DataFrame
        source    : "network" | "weblog"
    """

    def __init__(
        self,
        callback: Callable[[pd.DataFrame, str], None],
        poll_interval: float = 5.0,
    ):
        self.callback      = callback
        self.poll_interval = poll_interval

        self._net_monitor  = None   # Katman 1
        self._log_watcher  = None   # Katman 2

        self.web_log_path: Path | None = None
        self.layer1_active = False
        self.layer2_active = False

    # ── Public API ────────────────────────────────────────────

    def start(self) -> None:
        self._detect()
        self._launch()
        logger.info(
            f"LayeredMonitor — "
            f"Katman1(Ağ)={'✅' if self.layer1_active else '❌'}  "
            f"Katman2(WebLog)={'✅' if self.layer2_active else '❌'}"
            + (f"  Log: {self.web_log_path}" if self.web_log_path else "")
        )

    def stop(self) -> None:
        if self._net_monitor:
            self._net_monitor.stop()
        if self._log_watcher:
            self._log_watcher.stop()

    @property
    def is_running(self) -> bool:
        l1 = self._net_monitor.is_running  if self._net_monitor  else False
        l2 = self._log_watcher.is_running  if self._log_watcher  else False
        return l1 or l2

    def get_status(self) -> dict:
        return {
            "layer1_active":  self.layer1_active,
            "layer2_active":  self.layer2_active,
            "layer1_running": self._net_monitor.is_running if self._net_monitor else False,
            "layer2_running": self._log_watcher.is_running if self._log_watcher else False,
            "web_log":        str(self.web_log_path) if self.web_log_path else None,
            "os":             platform.system(),
        }

    def get_network_snapshot(self) -> dict:
        """Dashboard canlı panel için anlık ağ durumu."""
        if self._net_monitor:
            return self._net_monitor.get_snapshot()
        return {}

    # ── Ortam Algılama ────────────────────────────────────────

    def _detect(self) -> None:
        # Katman 2: web log dosyası var mı?
        for path_str in _WEB_LOG_CANDIDATES:
            p = Path(path_str)
            if p.exists() and p.stat().st_size > 0:
                self.web_log_path  = p
                self.layer2_active = True
                logger.info(f"Web log bulundu: {p}")
                break

        # Katman 1: psutil erişilebilir mi?
        # macOS'ta net_connections() tüm process'leri okumaya çalışır → AccessDenied
        # Alternatif: process bazlı bağlantı okuma (izin gerektirmez)
        try:
            import psutil
            # Önce global dene (Linux/Windows'ta çalışır)
            try:
                psutil.net_connections(kind="inet")
                self.layer1_active = True
            except (psutil.AccessDenied, PermissionError):
                # macOS fallback: kendi process'lerimizi oku
                _macos_net_connections()
                self.layer1_active = True
                logger.info("psutil macOS modu: process bazlı bağlantı okuma aktif")
        except ImportError:
            logger.warning("psutil kurulu değil — pip install psutil")
        except Exception as e:
            logger.warning(f"psutil erişim sorunu: {e}")

    def _launch(self) -> None:
        # ── Katman 1 ─────────────────────────────────────────
        if self.layer1_active:
            from core.network_monitor import NetworkMonitor

            def _net_cb(events):
                if not events:
                    return
                df = pd.DataFrame([e.to_dict() for e in events])
                self.callback(df, "network")

            self._net_monitor = NetworkMonitor(
                callback=_net_cb,
                poll_interval=self.poll_interval,
            )
            self._net_monitor.start()

        # ── Katman 2 ─────────────────────────────────────────
        if self.layer2_active and self.web_log_path:
            from core.watcher import LogWatcher

            def _log_cb(new_df, alerts_df):
                if alerts_df is not None and not alerts_df.empty:
                    self.callback(alerts_df, "weblog")

            self._log_watcher = LogWatcher(
                log_path      = self.web_log_path,
                callback      = _log_cb,
                poll_interval = self.poll_interval,
            )
            self._log_watcher.start()


# ─────────────────────────────────────────────────────────────
# Streamlit Singleton
# ─────────────────────────────────────────────────────────────

def get_or_create_monitor(session_state, poll_interval: float = 5.0) -> LayeredMonitor:
    """
    Streamlit her render'da bu fonksiyonu çağırır.
    session_state'te monitor yoksa oluşturur, varsa döndürür.
    """
    if session_state.get("layered_monitor") is None:

        def _cb(events_df: pd.DataFrame, source: str) -> None:
            key = "live_net" if source == "network" else "live_web"
            buf = session_state.get(key, [])
            for _, row in events_df.iterrows():
                buf.append({
                    **row.to_dict(),
                    "source":      source,
                    "received_at": datetime.now().strftime("%H:%M:%S"),
                })
            session_state[key] = buf[-200:]   # son 200 olay
            session_state["live_total"] = (
                session_state.get("live_total", 0) + len(events_df)
            )
            # ── Kalıcı depolama ───────────────────────────────
            try:
                from core.database import get_db
                get_db().save_alerts(events_df, log_source=source)
            except Exception as e:
                logger.warning(f"DB kayıt hatası ({source}): {e}")

        monitor = LayeredMonitor(callback=_cb, poll_interval=poll_interval)
        session_state["layered_monitor"] = monitor
        session_state["live_net"]        = []
        session_state["live_web"]        = []
        session_state["live_total"]      = 0

    return session_state["layered_monitor"]