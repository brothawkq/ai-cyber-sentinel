"""
core/database.py — Kalıcı Depolama Modülü (SQLite)
════════════════════════════════════════════════════
Sorumluluk:
    Tespit edilen tüm uyarıları ve ağ olaylarını SQLite
    veritabanına yazar. Sistem kapansa bile geçmiş kaybolmaz.

Neden SQLite:
    - Sıfır kurulum — pip install gerekmez, Python built-in
    - Tek dosya (data/sentinel.db) — taşınabilir, yedeklenebilir
    - Pandas ile doğrudan entegre (read_sql / to_sql)
    - Küçük/orta ölçekli projeler için yeterli (GB'larca veri)

Tablolar:
    alerts      : Tüm tespit edilen uyarılar (kural + ML + ağ)
    daily_stats : Günlük özet istatistikler (hız için önbelleklenir)

Thread Safety:
    SQLite'ın WAL modu aktif — birden fazla thread aynı anda
    okuyabilir, yazmalar sıralanır, kilit sorunu olmaz.
"""

import sqlite3
import logging
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from contextlib import contextmanager

import pandas as pd

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

logger = logging.getLogger(__name__)

# ── Şema ─────────────────────────────────────────────────────
_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    timestamp     TIMESTAMP,
    source_ip     TEXT,
    attack_type   TEXT,
    severity      TEXT,
    description   TEXT,
    evidence      TEXT,
    rule_id       TEXT,
    ai_summary    TEXT DEFAULT '',
    threat_score  INTEGER DEFAULT 0,
    threat_country TEXT DEFAULT '',
    threat_city   TEXT DEFAULT '',
    threat_isp    TEXT DEFAULT '',
    threat_badge  TEXT DEFAULT '',
    log_source    TEXT DEFAULT 'weblog',
    UNIQUE (timestamp, source_ip, rule_id)
);

CREATE TABLE IF NOT EXISTS daily_stats (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    date          TEXT UNIQUE,
    total_alerts  INTEGER DEFAULT 0,
    critical      INTEGER DEFAULT 0,
    high          INTEGER DEFAULT 0,
    medium        INTEGER DEFAULT 0,
    low           INTEGER DEFAULT 0,
    unique_ips    INTEGER DEFAULT 0,
    top_attack    TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp  ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity   ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip  ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id    ON alerts(rule_id);
-- Composite index: get_alerts(days, severity) sorgusunu O(log n)'e indirir.
-- 100K+ kayıtta WHERE severity = ? AND timestamp >= ? ORDER BY timestamp DESC
-- tek bir B-tree gecisiyle cozulur.
CREATE INDEX IF NOT EXISTS idx_alerts_ts_sev
    ON alerts(timestamp DESC, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_ip_ts
    ON alerts(source_ip, timestamp DESC);
"""


class SentinelDB:
    """
    AI Cyber Sentinel SQLite veritabanı yöneticisi.

    Thread-safe tasarım:
        - WAL modu: paralel okuma destekli
        - _lock: yazma operasyonlarını serialize eder
        - check_same_thread=False: birden fazla thread kullanabilir

    Kullanım:
        db = SentinelDB()
        db.save_alerts(alert_df)
        history = db.get_alerts(days=7)
    """

    def __init__(self, db_path: Path | str | None = None):
        if db_path is None:
            from config import DB_FILE
            db_path = DB_FILE
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    # ── Context Manager ───────────────────────────────────────

    @contextmanager
    def _conn(self):
        """Her operasyon için yeni bağlantı açar, kapandığında kapatır."""
        conn = sqlite3.connect(
            str(self._path),
            check_same_thread=False,
            # detect_types kaldırıldı — Python 3.12'de timezone offset hatası veriyordu
            # Timestamp dönüşümü pandas tarafından yapılıyor (get_alerts içinde)
        )
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            logger.error(f"DB işlem hatası: {e}")
            raise
        finally:
            conn.close()

    # ── Yazma Operasyonları ───────────────────────────────────

    def save_alerts(self, df: pd.DataFrame, log_source: str = "weblog") -> int:
        """
        Uyarı DataFrame'ini veritabanına kaydeder.
        Aynı (timestamp + source_ip + rule_id) kombinasyonu zaten
        varsa INSERT IGNORE ile atlanır — duplikasyon olmaz.

        Returns:
            Eklenen yeni kayıt sayısı
        """
        if df.empty:
            return 0

        rows = []
        for _, row in df.iterrows():
            ts = row.get("timestamp")
            if pd.isna(ts):
                ts = datetime.now(timezone.utc)
            elif hasattr(ts, "to_pydatetime"):
                ts = ts.to_pydatetime()

            rows.append((
                str(ts),
                str(row.get("source_ip",   "") or ""),
                str(row.get("attack_type", "") or ""),
                str(row.get("severity",    "") or ""),
                str(row.get("description", "") or "")[:500],
                str(row.get("evidence",    "") or "")[:300],
                str(row.get("rule_id",     "") or ""),
                str(row.get("ai_summary",  "") or ""),
                int(row.get("threat_score",  0) or 0),
                str(row.get("threat_country","") or ""),
                str(row.get("threat_city",  "") or ""),
                str(row.get("threat_isp",   "") or ""),
                str(row.get("threat_badge", "") or ""),
                log_source,
            ))

        sql = """
            INSERT OR IGNORE INTO alerts
              (timestamp, source_ip, attack_type, severity,
               description, evidence, rule_id, ai_summary,
               threat_score, threat_country, threat_city,
               threat_isp, threat_badge, log_source)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """

        with self._lock:
            with self._conn() as conn:
                before = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                conn.executemany(sql, rows)
                after  = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                added  = after - before

        if added > 0:
            logger.info(f"DB: {added} yeni uyarı kaydedildi (toplam: {after})")
            self._update_daily_stats()
        return added

    def _update_daily_stats(self) -> None:
        """Bugünün özet istatistiklerini günceller."""
        today = datetime.now().strftime("%Y-%m-%d")
        sql_read = """
            SELECT
                COUNT(*)           AS total,
                SUM(severity='critical') AS critical,
                SUM(severity='high')     AS high,
                SUM(severity='medium')   AS medium,
                SUM(severity='low')      AS low,
                COUNT(DISTINCT source_ip) AS unique_ips
            FROM alerts
            WHERE DATE(timestamp) = ?
        """
        sql_top = """
            SELECT attack_type, COUNT(*) AS cnt
            FROM alerts WHERE DATE(timestamp) = ?
            GROUP BY attack_type ORDER BY cnt DESC LIMIT 1
        """
        sql_upsert = """
            INSERT INTO daily_stats
              (date, total_alerts, critical, high, medium, low, unique_ips, top_attack)
            VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT(date) DO UPDATE SET
              total_alerts=excluded.total_alerts,
              critical=excluded.critical,
              high=excluded.high,
              medium=excluded.medium,
              low=excluded.low,
              unique_ips=excluded.unique_ips,
              top_attack=excluded.top_attack
        """
        try:
            with self._conn() as conn:
                s    = conn.execute(sql_read, (today,)).fetchone()
                top  = conn.execute(sql_top,  (today,)).fetchone()
                top_attack = top["attack_type"] if top else ""
                conn.execute(sql_upsert, (
                    today,
                    s["total"]    or 0,
                    s["critical"] or 0,
                    s["high"]     or 0,
                    s["medium"]   or 0,
                    s["low"]      or 0,
                    s["unique_ips"] or 0,
                    top_attack,
                ))
        except Exception as e:
            logger.warning(f"daily_stats güncelleme hatası: {e}")

    # ── Okuma Operasyonları ───────────────────────────────────

    def get_alerts(
        self,
        days:       int    = 30,
        severity:   list   | None = None,
        attack_type: str   | None = None,
        source_ip:  str    | None = None,
        limit:      int    = 1000,
    ) -> pd.DataFrame:
        """
        Geçmiş uyarıları filtreli olarak döndürür.

        Args:
            days        : Kaç günlük geçmiş (varsayılan 30)
            severity    : Şiddet filtresi ["critical","high",...]
            attack_type : Saldırı türü filtresi
            source_ip   : IP filtresi
            limit       : Maksimum kayıt sayısı

        Returns:
            Filtrelenmiş uyarılar DataFrame'i, yeniden eskiye sıralı
        """
        since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        conditions = ["DATE(timestamp) >= ?"]
        params: list = [since]

        if severity:
            placeholders = ",".join("?" * len(severity))
            conditions.append(f"severity IN ({placeholders})")
            params.extend(severity)
        if attack_type:
            conditions.append("attack_type = ?")
            params.append(attack_type)
        if source_ip:
            conditions.append("source_ip = ?")
            params.append(source_ip)

        where = " AND ".join(conditions)
        sql   = f"""
            SELECT * FROM alerts
            WHERE {where}
            ORDER BY timestamp DESC
            LIMIT ?
        """
        params.append(limit)

        try:
            with self._conn() as conn:
                rows = conn.execute(sql, params).fetchall()
            if not rows:
                return pd.DataFrame()
            df = pd.DataFrame([dict(r) for r in rows])
            df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
            return df
        except Exception as e:
            logger.error(f"get_alerts hatası: {e}")
            return pd.DataFrame()

    def get_daily_stats(self, days: int = 30) -> pd.DataFrame:
        """Son N günün günlük özet istatistiklerini döndürür."""
        since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        sql   = """
            SELECT * FROM daily_stats
            WHERE date >= ?
            ORDER BY date ASC
        """
        try:
            with self._conn() as conn:
                rows = conn.execute(sql, (since,)).fetchall()
            if not rows:
                return pd.DataFrame()
            return pd.DataFrame([dict(r) for r in rows])
        except Exception as e:
            logger.error(f"get_daily_stats hatası: {e}")
            return pd.DataFrame()

    def get_top_attackers(self, days: int = 30, limit: int = 10) -> pd.DataFrame:
        """En çok saldıran IP'leri döndürür."""
        since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        sql   = """
            SELECT
                source_ip,
                COUNT(*)                           AS total_alerts,
                SUM(severity = 'critical')         AS critical_count,
                MAX(threat_score)                  AS max_threat_score,
                MAX(threat_country)                AS country,
                MAX(threat_isp)                    AS isp,
                MAX(timestamp)                     AS last_seen,
                GROUP_CONCAT(DISTINCT attack_type) AS attack_types
            FROM alerts
            WHERE DATE(timestamp) >= ?
            GROUP BY source_ip
            ORDER BY total_alerts DESC
            LIMIT ?
        """
        try:
            with self._conn() as conn:
                rows = conn.execute(sql, (since, limit)).fetchall()
            if not rows:
                return pd.DataFrame()
            return pd.DataFrame([dict(r) for r in rows])
        except Exception as e:
            logger.error(f"get_top_attackers hatası: {e}")
            return pd.DataFrame()

    def get_attack_trends(self, days: int = 30) -> pd.DataFrame:
        """Günlük saldırı trendi — grafik için."""
        since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        sql   = """
            SELECT
                DATE(timestamp)   AS date,
                attack_type,
                COUNT(*)          AS count
            FROM alerts
            WHERE DATE(timestamp) >= ?
            GROUP BY DATE(timestamp), attack_type
            ORDER BY date ASC
        """
        try:
            with self._conn() as conn:
                rows = conn.execute(sql, (since,)).fetchall()
            if not rows:
                return pd.DataFrame()
            return pd.DataFrame([dict(r) for r in rows])
        except Exception as e:
            logger.error(f"get_attack_trends hatası: {e}")
            return pd.DataFrame()

    def get_summary(self) -> dict:
        """Toplam istatistik özeti."""
        sql = """
            SELECT
                COUNT(*)                       AS total_alerts,
                SUM(severity = 'critical')     AS critical,
                SUM(severity = 'high')         AS high,
                COUNT(DISTINCT source_ip)      AS unique_ips,
                COUNT(DISTINCT DATE(timestamp)) AS active_days,
                MIN(timestamp)                 AS first_alert,
                MAX(timestamp)                 AS last_alert
            FROM alerts
        """
        try:
            with self._conn() as conn:
                row = conn.execute(sql).fetchone()
            return dict(row) if row else {}
        except Exception as e:
            logger.error(f"get_summary hatası: {e}")
            return {}

    def total_alerts(self) -> int:
        """Toplam kayıt sayısı."""
        try:
            with self._conn() as conn:
                return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        except Exception:
            return 0

    # ── Bakım ─────────────────────────────────────────────────

    def cleanup_old_records(self, keep_days: int = 90) -> int:
        """90 günden eski kayıtları temizler, disk kullanımını kontrol eder.

        DÜZELTME (BUG #1): VACUUM, SQLite'ta açık bir transaction içinde
        çalışamaz — 'cannot VACUUM from within a transaction' hatası verir
        ve DELETE sessizce geri alınırdı. Artık:
          Adım 1 → DELETE kendi transaction'ında commit edilir.
          Adım 2 → VACUUM commit SONRASI, isolation_level=None (autocommit)
                   modunda ayrı bir bağlantıda çalıştırılır.
        """
        cutoff = (datetime.now() - timedelta(days=keep_days)).strftime("%Y-%m-%d")
        deleted = 0
        try:
            # ── Adım 1: DELETE — transaction'ını kapatmak için ayrı with bloğu ──
            with self._lock:
                with self._conn() as conn:
                    result  = conn.execute(
                        "DELETE FROM alerts WHERE DATE(timestamp) < ?", (cutoff,)
                    )
                    deleted = result.rowcount
            # ── Adım 2: VACUUM — transaction DIŞINDA, autocommit modunda ─────
            # _lock dışında: VACUUM uzun sürebilir, diğer okuma thread'lerini bloklamaz
            if deleted > 0:
                conn_vac = __import__('sqlite3').connect(str(self._path), check_same_thread=False)
                conn_vac.isolation_level = None   # autocommit — VACUUM için zorunlu
                try:
                    conn_vac.execute("VACUUM")
                finally:
                    conn_vac.close()
                logger.info(f"DB temizleme: {deleted} eski kayıt silindi, VACUUM tamamlandı")
            return deleted
        except Exception as e:
            logger.error(f"cleanup hatası: {e}")
            return 0

    def db_size_mb(self) -> float:
        """Veritabanı dosyasının MB cinsinden boyutu."""
        try:
            return round(self._path.stat().st_size / 1_048_576, 2)
        except Exception:
            return 0.0

    # ── Init ──────────────────────────────────────────────────

    def _init_db(self) -> None:
        """Tabloları oluşturur (yoksa), şemayı uygular."""
        try:
            with self._conn() as conn:
                conn.executescript(_SCHEMA)
            logger.info(f"DB hazır: {self._path} ({self.db_size_mb()} MB)")
        except Exception as e:
            logger.error(f"DB init hatası: {e}")


# ─────────────────────────────────────────────────────────────
# Singleton — uygulama boyunca tek instance
# ─────────────────────────────────────────────────────────────

_instance: SentinelDB | None = None
_instance_lock = threading.Lock()


def get_db() -> SentinelDB:
    """
    Uygulama genelinde tek SentinelDB instance'ı döndürür.
    Thread-safe singleton pattern.
    """
    global _instance
    if _instance is None:
        with _instance_lock:
            if _instance is None:
                _instance = SentinelDB()
    return _instance


# ─────────────────────────────────────────────────────────────
# Hızlı Test: python core/database.py
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import logging
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s | %(name)s | %(message)s")

    db = get_db()

    # Test verisi
    test_df = pd.DataFrame([
        {
            "timestamp":   pd.Timestamp("2026-03-05 08:04:16", tz="UTC"),
            "source_ip":   "198.51.100.77",
            "attack_type": "SQL Injection",
            "severity":    "critical",
            "description": "UNION SELECT saldırısı tespit edildi",
            "evidence":    "/page?id=1 UNION SELECT username,password FROM users--",
            "rule_id":     "SQLI_001",
            "ai_summary":  "",
            "threat_score": 95,
            "threat_country": "🇳🇱 NL",
            "threat_city":    "Amsterdam",
            "threat_isp":     "DigitalOcean",
            "threat_badge":   "🔴 Kritik · 🇳🇱 NL · Amsterdam",
        },
    ])

    added = db.save_alerts(test_df)
    print(f"\n✅ {added} kayıt eklendi")
    print(f"📊 Toplam: {db.total_alerts()} uyarı")
    print(f"💾 DB boyutu: {db.db_size_mb()} MB")

    history = db.get_alerts(days=30)
    print(f"\n📋 Son 30 gün: {len(history)} uyarı")
    if not history.empty:
        print(history[["timestamp","source_ip","attack_type","severity"]].to_string())

    summary = db.get_summary()
    print(f"\n📈 Özet: {summary}")