"""
core/watcher.py — Gerçek Zamanlı Log İzleme Modülü
════════════════════════════════════════════════════
DEĞİŞİKLİK: __main__ bloğu artık sonsuz döngüde çalışır (3sn'de durmaz).
Streamlit entegrasyonu için session_state tabanlı singleton pattern eklendi.
"""

import os
import time
import threading
import logging
import queue
from pathlib import Path
from typing import Callable

import pandas as pd

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from config import LOG_FILE

logger = logging.getLogger(__name__)


class LogWatcher:
    """
    Log dosyasını periyodik olarak kontrol eden arka plan izleyicisi.

    Thread-safe tasarım:
        start() bir daemon thread başlatır.
        stop() thread'i güvenle durdurur.
        Daemon thread, ana program kapandığında otomatik ölür.
    """

    def __init__(
        self,
        log_path: str | Path,
        callback: Callable[[pd.DataFrame, pd.DataFrame], None],
        poll_interval: float = 2.0,
    ):
        self.log_path      = Path(log_path)
        self.callback      = callback
        self.poll_interval = poll_interval
        self._stop_event   = threading.Event()
        self._thread: threading.Thread | None = None
        self._file_pos: int  = 0
        self._file_inode: int = 0   # Log rotation tespiti için inode takibi
        self._use_watchdog = self._check_watchdog()

        # DÜZELTME (BUG #3): DetectionEngine ve LogParser her poll döngüsünde
        # yeniden oluşturuluyordu (her 2 saniyede disk I/O + regex compile + ML init).
        # Artık __init__'te bir kez oluşturulup cache'leniyorlar.
        from core.log_parser import LogParser
        from core.detection_engine import DetectionEngine
        self._parser = None          # İlk log okumada başlatılır
        self._engine = DetectionEngine()
        logger.info("DetectionEngine singleton başlatıldı.")

    # ── Dışa Açık Metotlar ────────────────────────────────────

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            logger.warning("LogWatcher zaten çalışıyor.")
            return
        self._seek_to_end()
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._watch_loop,
            name="LogWatcher",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            f"LogWatcher başlatıldı — "
            f"dosya: {self.log_path} | "
            f"aralık: {self.poll_interval}s"
        )

    def stop(self) -> None:
        if not self._thread:
            return
        self._stop_event.set()
        self._thread.join(timeout=5)
        logger.info("LogWatcher durduruldu.")

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ── İç Metotlar ───────────────────────────────────────────

    def _seek_to_end(self) -> None:
        if self.log_path.exists():
            stat = self.log_path.stat()
            self._file_pos   = stat.st_size
            self._file_inode = stat.st_ino
        else:
            self._file_pos   = 0
            self._file_inode = 0

    def _watch_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._check_for_new_lines()
            except Exception as e:
                logger.error(f"İzleme döngüsü hatası: {e}", exc_info=True)
            self._stop_event.wait(timeout=self.poll_interval)

    def _check_for_new_lines(self) -> None:
        if not self.log_path.exists():
            return
        try:
            stat = self.log_path.stat()
        except OSError:
            return
        current_size  = stat.st_size
        current_inode = stat.st_ino

        # ── Log Rotation Tespiti (inode değişimi VEYA küçülen boyut) ──
        # Logrotate yeni dosya oluştururken inode değişir.
        # Truncate durumunda (copytruncate) boyut küçülür.
        rotated = (
            (self._file_inode != 0 and current_inode != self._file_inode)
            or current_size < self._file_pos
        )
        if rotated:
            logger.info(
                f"Log dosyası rotate edildi "
                f"(inode: {self._file_inode}→{current_inode}, "
                f"pos: {self._file_pos}→0). Baştan okunuyor."
            )
            self._file_pos   = 0
            self._file_inode = current_inode

        if current_size == self._file_pos:
            return

        new_lines = self._read_new_lines()
        if new_lines:
            logger.info(f"{len(new_lines)} yeni satır tespit edildi.")
            self._process_new_lines(new_lines)

    def _read_new_lines(self) -> list[str]:
        new_lines = []
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                # İnode'u dosyayı açtıktan sonra al — race condition'ı minimize et
                try:
                    self._file_inode = os.fstat(f.fileno()).st_ino
                except OSError:
                    pass
                f.seek(self._file_pos)
                chunk = f.read()
                self._file_pos = f.tell()
            new_lines = [l.strip() for l in chunk.splitlines() if l.strip()]
        except OSError as e:
            logger.error(f"Dosya okuma hatası: {e}")
        return new_lines

    def _process_new_lines(self, lines: list[str]) -> None:
        # DÜZELTME (BUG #3): Önceki versiyon her çağrıda LogParser() ve
        # DetectionEngine() oluşturuyordu (her 2sn'de JSON yükleme + regex
        # compile + ML init). Artık __init__'te oluşturulan singleton'lar kullanılıyor.
        from core.log_parser import LogParser
        import tempfile, os
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".log", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write("\n".join(lines))
            tmp_path = tmp.name
        try:
            # Geçici dosya için yeni parser (singleton parser log_path değiştiremez
            # çünkü __init__'teki parser asıl dosyayı izlemek için tutulmuş)
            temp_parser = LogParser(tmp_path)
            new_df      = temp_parser.parse()
            if new_df.empty:
                return
            # Singleton engine kullan — yeniden init YOK
            alerts_df = self._engine.analyze(new_df)
            # ── Kalıcı depolama ───────────────────────────────
            if not alerts_df.empty:
                try:
                    from core.database import get_db
                    get_db().save_alerts(alerts_df, log_source="weblog")
                except Exception as e:
                    logger.warning(f"DB kayıt hatası: {e}")
            self.callback(new_df, alerts_df)
        finally:
            os.unlink(tmp_path)

    def _check_watchdog(self) -> bool:
        try:
            import watchdog  # noqa: F401
            return True
        except ImportError:
            return False


# ─────────────────────────────────────────────────────────────
# Streamlit Entegrasyonu — Singleton Helper
# ─────────────────────────────────────────────────────────────

def get_or_create_watcher(log_path: str, session_state) -> "LogWatcher":
    """
    Streamlit session_state'te tek bir LogWatcher instance'ı tutar.
    Her sayfa yenilenmesinde yeni watcher açılmaz.

    DÜZELTME (BUG #2): Önceki versiyon callback'i doğrudan daemon thread'den
    session_state'e yazıyordu. Streamlit session_state thread-safe DEĞİLDİR —
    farklı thread'den yazma veri bozulmasına veya AttributeError'a yol açar.

    Yeni yaklaşım:
      - Daemon thread sadece queue.Queue'ya koyar (thread-safe)
      - Dashboard (ana Streamlit thread'i) drain_alert_queue() çağırarak
        queue'dan session_state'e GÜVENLİ şekilde aktarır

    Kullanım (app.py içinde):
        from core.watcher import get_or_create_watcher, drain_alert_queue
        watcher = get_or_create_watcher(str(LOG_FILE), st.session_state)
        drain_alert_queue(st.session_state)   # Her yenileme döngüsünde çağır
    """
    # Queue'yu session_state'te başlat
    if "alert_queue" not in session_state:
        session_state["alert_queue"] = queue.Queue(maxsize=500)

    if "log_watcher" not in session_state or session_state["log_watcher"] is None:
        q = session_state["alert_queue"]

        def _callback(new_df: pd.DataFrame, alerts_df: pd.DataFrame) -> None:
            # Thread-safe: SADECE queue'ya koy, session_state'e DOKUNMA
            if not alerts_df.empty:
                for _, row in alerts_df.iterrows():
                    try:
                        q.put_nowait(row.to_dict())
                    except queue.Full:
                        # Kuyruk doluysa en eski olayı düşür (backpressure)
                        try:
                            q.get_nowait()
                            q.put_nowait(row.to_dict())
                        except queue.Empty:
                            pass

        watcher = LogWatcher(log_path, callback=_callback, poll_interval=2.0)
        session_state["log_watcher"] = watcher

    return session_state["log_watcher"]


def drain_alert_queue(session_state) -> int:
    """
    Queue'daki olayları session_state'e ANA THREAD'DEN (Streamlit script thread)
    güvenli şekilde aktarır.

    Dashboard'un yenileme döngüsünde her seferinde çağrılmalıdır:
        drain_alert_queue(st.session_state)

    Returns:
        Aktarılan olay sayısı
    """
    q: queue.Queue | None = session_state.get("alert_queue")
    if not q:
        return 0

    if "live_alerts" not in session_state:
        session_state["live_alerts"] = []

    drained = 0
    while drained < 100:   # Tek turda max 100 olay aktar (UI bloklanmasın)
        try:
            event = q.get_nowait()
            session_state["live_alerts"].append(event)
            drained += 1
        except queue.Empty:
            break

    # Son 100 olayı tut
    if drained > 0:
        session_state["live_alerts"] = session_state["live_alerts"][-100:]
        session_state["live_event_count"] = (
            session_state.get("live_event_count", 0) + drained
        )
    return drained


# ─────────────────────────────────────────────────────────────
# Hızlı Test: python core/watcher.py
# ─────────────────────────────────────────────────────────────
# DÜZELTME: Eski versiyon time.sleep(3) → watcher.stop() yapıyordu.
# Yeni versiyon: Ctrl+C ile durdurana kadar sürekli çalışır.

if __name__ == "__main__":
    import os
    logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")

    TEST_LOG = Path("data/sample_access.log")

    def on_new_events(new_df: pd.DataFrame, alerts_df: pd.DataFrame) -> None:
        print(f"\n  📥 {len(new_df)} yeni satır | 🚨 {len(alerts_df)} uyarı")
        if not alerts_df.empty:
            for _, row in alerts_df.iterrows():
                print(f"     [{row['severity'].upper():8}] {row['attack_type']} — {row['source_ip']}")

    watcher = LogWatcher(TEST_LOG, callback=on_new_events, poll_interval=2.0)
    watcher.start()

    print("=" * 50)
    print("LogWatcher çalışıyor.")
    print(f"İzlenen dosya: {TEST_LOG}")
    print("Durdurmak için: Ctrl+C")
    print("=" * 50)

    # ─── DÜZELTME: 3sn'de durmak yerine Ctrl+C'ye kadar çalış ───
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n⏹  Durduruluyor...")
        watcher.stop()
        print("✅ LogWatcher durduruldu.")