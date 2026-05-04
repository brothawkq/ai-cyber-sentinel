"""
tests/test_database.py -- SentinelDB Birim Testleri
====================================================
Kapsam:
  - save_alerts()  : yazma, INSERT OR IGNORE duplikasyon koruması
  - get_alerts()   : filtreli okuma (severity, days, ip, limit)
  - get_summary()  : istatistik dogrulama
  - cleanup_old_records() : VACUUM bug fix dogrulamasi (transaction hatası yok)
  - db_size_mb()   : dosya boyutu
  - total_alerts() : sayaç tutarlılığı
  - get_top_attackers() / get_attack_trends() / get_daily_stats()
"""

import sys, os, tempfile, logging
from pathlib import Path
from datetime import datetime, timezone, timedelta

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
logging.disable(logging.CRITICAL)

from core.database import SentinelDB

# ── pytest opsiyonel stub ─────────────────────────────────────
try:
    import pytest
    HAS_PYTEST = True
except ImportError:
    HAS_PYTEST = False
    class _Pytest:
        class raises:
            def __init__(self, exc): self.exc = exc
            def __enter__(self): return self
            def __exit__(self, et, ev, tb):
                if et is None: raise AssertionError(f"{self.exc.__name__} firlatilmadi")
                return issubclass(et, self.exc)
    pytest = _Pytest()


# ── Yardımcı ─────────────────────────────────────────────────

def _tmp_db() -> SentinelDB:
    """Her test için izole geçici DB döndürür."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return SentinelDB(db_path=path)


def _alert_row(
    ip="1.2.3.4",
    attack="SQL Injection",
    severity="critical",
    rule_id="SQLI_001",
    ts=None,
) -> dict:
    return {
        "timestamp":    ts or pd.Timestamp.now(tz="UTC"),
        "source_ip":    ip,
        "attack_type":  attack,
        "severity":     severity,
        "description":  "Test açıklaması",
        "evidence":     "/page?id=1 UNION SELECT *",
        "rule_id":      rule_id,
        "ai_summary":   "",
        "threat_score": 90,
        "threat_country": "TR",
        "threat_city":    "Istanbul",
        "threat_isp":     "TestISP",
        "threat_badge":   "Test badge",
    }


def _df(*rows) -> pd.DataFrame:
    return pd.DataFrame(list(rows))


# ─────────────────────────────────────────────────────────────
# TestSentinelDB
# ─────────────────────────────────────────────────────────────

class TestSentinelDB:

    # ── Init & temel ─────────────────────────────────────────

    def test_init_creates_db_file(self):
        db = _tmp_db()
        assert Path(db._path).exists()

    def test_total_alerts_starts_zero(self):
        assert _tmp_db().total_alerts() == 0

    def test_db_size_mb_returns_float(self):
        assert isinstance(_tmp_db().db_size_mb(), float)

    # ── save_alerts ───────────────────────────────────────────

    def test_save_single_alert(self):
        db = _tmp_db()
        added = db.save_alerts(_df(_alert_row()))
        assert added == 1
        assert db.total_alerts() == 1

    def test_save_multiple_alerts(self):
        db = _tmp_db()
        rows = [_alert_row(ip=f"10.0.0.{i}", rule_id=f"T{i:03d}") for i in range(5)]
        added = db.save_alerts(_df(*rows))
        assert added == 5
        assert db.total_alerts() == 5

    def test_save_empty_df_returns_zero(self):
        assert _tmp_db().save_alerts(pd.DataFrame()) == 0

    def test_duplicate_ignored_insert_or_ignore(self):
        """Aynı (timestamp + source_ip + rule_id) ikinci kez eklenirse sayaç artmamalı."""
        db  = _tmp_db()
        row = _alert_row()
        db.save_alerts(_df(row))
        db.save_alerts(_df(row))          # tamamen aynı satır
        assert db.total_alerts() == 1, "INSERT OR IGNORE çalışmıyor — duplikasyon var"

    def test_different_rule_ids_both_saved(self):
        db   = _tmp_db()
        row1 = _alert_row(rule_id="SQLI_001")
        row2 = _alert_row(rule_id="XSS_001")  # farklı rule_id → farklı kayıt
        db.save_alerts(_df(row1))
        db.save_alerts(_df(row2))
        assert db.total_alerts() == 2

    # ── get_alerts ────────────────────────────────────────────

    def test_get_alerts_returns_dataframe(self):
        db = _tmp_db()
        db.save_alerts(_df(_alert_row()))
        result = db.get_alerts()
        assert isinstance(result, pd.DataFrame)
        assert len(result) == 1

    def test_get_alerts_severity_filter(self):
        db = _tmp_db()
        db.save_alerts(_df(
            _alert_row(severity="critical", rule_id="R1"),
            _alert_row(severity="low",      rule_id="R2"),
        ))
        result = db.get_alerts(severity=["critical"])
        assert len(result) == 1
        assert result.iloc[0]["severity"] == "critical"

    def test_get_alerts_source_ip_filter(self):
        db = _tmp_db()
        db.save_alerts(_df(
            _alert_row(ip="1.1.1.1", rule_id="R1"),
            _alert_row(ip="2.2.2.2", rule_id="R2"),
        ))
        result = db.get_alerts(source_ip="1.1.1.1")
        assert len(result) == 1
        assert result.iloc[0]["source_ip"] == "1.1.1.1"

    def test_get_alerts_limit(self):
        db   = _tmp_db()
        rows = [_alert_row(ip=f"10.0.{i}.1", rule_id=f"R{i}") for i in range(10)]
        db.save_alerts(_df(*rows))
        result = db.get_alerts(limit=3)
        assert len(result) == 3

    def test_get_alerts_empty_db_returns_empty_df(self):
        result = _tmp_db().get_alerts()
        assert result.empty

    def test_get_alerts_timestamp_is_datetime(self):
        db = _tmp_db()
        db.save_alerts(_df(_alert_row()))
        result = db.get_alerts()
        assert pd.api.types.is_datetime64_any_dtype(result["timestamp"])

    def test_get_alerts_days_filter(self):
        """60 gün önceki kayıt son 30 günlük filtrede çıkmamalı."""
        db     = _tmp_db()
        old_ts = pd.Timestamp(datetime.now(timezone.utc) - timedelta(days=60))
        new_ts = pd.Timestamp(datetime.now(timezone.utc))
        db.save_alerts(_df(
            _alert_row(ts=old_ts, rule_id="OLD"),
            _alert_row(ts=new_ts, rule_id="NEW"),
        ))
        result = db.get_alerts(days=30)
        rule_ids = result["rule_id"].tolist()
        assert "NEW" in rule_ids, "Yeni kayıt görünmüyor"
        assert "OLD" not in rule_ids, "60 günlük kayıt 30 günlük filtreye girdi"

    # ── get_summary ───────────────────────────────────────────

    def test_get_summary_keys(self):
        db = _tmp_db()
        db.save_alerts(_df(_alert_row()))
        s  = db.get_summary()
        for key in ["total_alerts", "critical", "unique_ips"]:
            assert key in s, f"Eksik anahtar: {key}"

    def test_get_summary_counts_correctly(self):
        db = _tmp_db()
        db.save_alerts(_df(
            _alert_row(severity="critical", ip="1.1.1.1", rule_id="R1"),
            _alert_row(severity="high",     ip="2.2.2.2", rule_id="R2"),
        ))
        s = db.get_summary()
        assert s["total_alerts"] == 2
        assert s["critical"]     == 1
        assert s["unique_ips"]   == 2

    def test_get_summary_empty_db(self):
        s = _tmp_db().get_summary()
        assert s.get("total_alerts", 0) == 0

    # ── cleanup_old_records (VACUUM bug fix dogrulaması) ──────

    def test_cleanup_does_not_raise(self):
        """
        VACUUM bug fix dogrulaması (BUG #1):
        cleanup_old_records() artık VACUUM'u transaction dısında çalıstırdığı
        için 'cannot VACUUM from within a transaction' hatası fırlatmamalı.
        """
        db = _tmp_db()
        db.save_alerts(_df(
            _alert_row(ts=pd.Timestamp("2020-01-01", tz="UTC"), rule_id="OLD")
        ))
        try:
            deleted = db.cleanup_old_records(keep_days=30)
            assert deleted == 1, f"1 kayıt silinmeli, {deleted} silindi"
        except Exception as e:
            raise AssertionError(f"cleanup_old_records hata fırlattı: {e}")

    def test_cleanup_keeps_recent_records(self):
        db   = _tmp_db()
        now  = pd.Timestamp(datetime.now(timezone.utc))
        db.save_alerts(_df(_alert_row(ts=now, rule_id="RECENT")))
        db.cleanup_old_records(keep_days=30)
        assert db.total_alerts() == 1, "Yeni kayıt silinmemeli"

    def test_cleanup_empty_db_returns_zero(self):
        assert _tmp_db().cleanup_old_records() == 0

    # ── get_top_attackers / get_attack_trends / get_daily_stats

    def test_get_top_attackers_returns_dataframe(self):
        db = _tmp_db()
        db.save_alerts(_df(
            _alert_row(ip="5.5.5.5", rule_id="R1"),
            _alert_row(ip="5.5.5.5", rule_id="R2"),
            _alert_row(ip="6.6.6.6", rule_id="R3"),
        ))
        result = db.get_top_attackers(days=30)
        assert isinstance(result, pd.DataFrame)
        assert len(result) >= 1
        assert result.iloc[0]["source_ip"] == "5.5.5.5"  # En çok saldıran

    def test_get_attack_trends_returns_dataframe(self):
        db = _tmp_db()
        db.save_alerts(_df(_alert_row()))
        result = db.get_attack_trends(days=30)
        assert isinstance(result, pd.DataFrame)

    def test_get_daily_stats_returns_dataframe(self):
        db = _tmp_db()
        db.save_alerts(_df(_alert_row()))
        result = db.get_daily_stats(days=30)
        assert isinstance(result, pd.DataFrame)

    # ── Log source ────────────────────────────────────────────

    def test_log_source_saved_correctly(self):
        db = _tmp_db()
        db.save_alerts(_df(_alert_row()), log_source="network")
        result = db.get_alerts()
        assert result.iloc[0]["log_source"] == "network"


# ─────────────────────────────────────────────────────────────
# Dogrudan Çalıstırma
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    passed = 0; failed = 0

    def run(name, fn):
        global passed, failed
        try:
            fn()
            print(f"  ✅ {name}")
            passed += 1
        except Exception as e:
            print(f"  ❌ {name}: {e}")
            failed += 1

    t = TestSentinelDB()
    print("\n-- TestSentinelDB -----------------------------------------")
    run("init_creates_db_file",              t.test_init_creates_db_file)
    run("total_alerts_starts_zero",          t.test_total_alerts_starts_zero)
    run("db_size_mb_returns_float",          t.test_db_size_mb_returns_float)
    run("save_single_alert",                 t.test_save_single_alert)
    run("save_multiple_alerts",              t.test_save_multiple_alerts)
    run("save_empty_df_returns_zero",        t.test_save_empty_df_returns_zero)
    run("duplicate_ignored",                 t.test_duplicate_ignored_insert_or_ignore)
    run("different_rule_ids_both_saved",     t.test_different_rule_ids_both_saved)
    run("get_alerts_returns_dataframe",      t.test_get_alerts_returns_dataframe)
    run("get_alerts_severity_filter",        t.test_get_alerts_severity_filter)
    run("get_alerts_source_ip_filter",       t.test_get_alerts_source_ip_filter)
    run("get_alerts_limit",                  t.test_get_alerts_limit)
    run("get_alerts_empty_db",               t.test_get_alerts_empty_db_returns_empty_df)
    run("get_alerts_timestamp_is_datetime",  t.test_get_alerts_timestamp_is_datetime)
    run("get_alerts_days_filter",            t.test_get_alerts_days_filter)
    run("get_summary_keys",                  t.test_get_summary_keys)
    run("get_summary_counts_correctly",      t.test_get_summary_counts_correctly)
    run("get_summary_empty_db",              t.test_get_summary_empty_db)
    run("cleanup_does_not_raise [BUG#1]",    t.test_cleanup_does_not_raise)
    run("cleanup_keeps_recent_records",      t.test_cleanup_keeps_recent_records)
    run("cleanup_empty_db_returns_zero",     t.test_cleanup_empty_db_returns_zero)
    run("get_top_attackers_returns_df",      t.test_get_top_attackers_returns_dataframe)
    run("get_attack_trends_returns_df",      t.test_get_attack_trends_returns_dataframe)
    run("get_daily_stats_returns_df",        t.test_get_daily_stats_returns_dataframe)
    run("log_source_saved_correctly",        t.test_log_source_saved_correctly)

    print(f"""
==========================================
  Gecen     : {passed}
  Basarisiz : {failed}
  Toplam    : {passed + failed}
==========================================""")

    import sys
    sys.exit(0 if failed == 0 else 1)
