"""
tests/test_detection.py — Birim Testleri
═════════════════════════════════════════
pytest kuruluysa:
    python -m pytest tests/ -v

pytest yoksa (geliştirme ortamı):
    python tests/test_detection.py
"""

import sys
import json
import re
import os
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.log_parser       import LogParser
from core.detection_engine import DetectionEngine, DetectionEvent
from core.ml_engine        import MLAnomalyDetector
from core.notifier         import NotificationManager, AlertMessage
from config                import LOG_FILE, PATTERNS_FILE

# ── pytest opsiyonel stub ─────────────────────────────────────
try:
    import pytest
except ImportError:
    class _Pytest:
        class raises:
            def __init__(self, exc): self.exc = exc
            def __enter__(self): return self
            def __exit__(self, et, ev, tb):
                if et is None: raise AssertionError(f"{self.exc.__name__} fırlatılmadı")
                return issubclass(et, self.exc)
        @staticmethod
        def fail(msg): raise AssertionError(msg)
        @staticmethod
        def skip(msg): print(f"  SKIP: {msg}"); raise _SkipTest(msg)
        @staticmethod
        def fixture(*a, **kw):
            def dec(fn): return fn
            return dec
    class _SkipTest(Exception): pass
    pytest = _Pytest()


# ─────────────────────────────────────────────────────────────
# Ortak Test Verisi
# ─────────────────────────────────────────────────────────────

def _make_minimal_row(
    ip="192.168.1.1", path="/index.html",
    status=200, ua="Mozilla/5.0",
    is_error=False, is_auth_fail=False,
) -> dict:
    """Tek bir temiz log satırı dict'i döndürür."""
    return {
        "timestamp":    pd.Timestamp("2026-03-05 08:00:00", tz="UTC"),
        "ip":           ip,
        "method":       "GET",
        "path":         path,
        "status":       pd.array([status], dtype="Int64")[0],
        "size":         pd.array([1024], dtype="Int64")[0],
        "user_agent":   ua,
        "referer":      "-",
        "hour":         8,
        "is_error":     is_error,
        "is_auth_fail": is_auth_fail,
        "full_request": f"{path} {ua}",
        "time":         "05/Mar/2026:08:00:00 +0000",
        "ident":        "-",
        "user":         "-",
    }


def _get_parsed_df() -> pd.DataFrame:
    return LogParser(LOG_FILE).parse()


def _get_alerts_df(parsed_df: pd.DataFrame) -> pd.DataFrame:
    return DetectionEngine().analyze(parsed_df)


def _make_sqli_df() -> pd.DataFrame:
    return pd.DataFrame([_make_minimal_row(
        ip="10.0.0.99",
        path="/page?id=1 UNION SELECT username,password FROM users--",
        status=400, ua="sqlmap/1.7",
        is_error=True,
    )])


def _make_brute_force_df(count: int = 12) -> pd.DataFrame:
    base = pd.Timestamp("2026-03-05 08:00:00", tz="UTC")
    rows = []
    for i in range(count):
        row = _make_minimal_row(
            ip="203.0.113.99", path="/api/login",
            status=401, ua="python-requests/2.28",
            is_error=True, is_auth_fail=True,
        )
        row["timestamp"] = base + pd.Timedelta(seconds=i * 2)
        row["method"]    = "POST"
        rows.append(row)
    return pd.DataFrame(rows)


def _make_sample_alerts() -> pd.DataFrame:
    return pd.DataFrame([
        {
            "timestamp":   pd.Timestamp.now(),
            "source_ip":   "1.2.3.4",
            "attack_type": "SQL Injection",
            "severity":    "critical",
            "rule_id":     "SQLI_001",
            "description": "Test",
            "evidence":    "/page?id=1",
        },
        {
            "timestamp":   pd.Timestamp.now(),
            "source_ip":   "5.6.7.8",
            "attack_type": "Brute Force",
            "severity":    "high",
            "rule_id":     "BF_001",
            "description": "10 deneme",
            "evidence":    "/login",
        },
    ])


# ─────────────────────────────────────────────────────────────
# TestLogParser
# ─────────────────────────────────────────────────────────────

class TestLogParser:

    def test_parse_returns_dataframe(self):
        assert isinstance(_get_parsed_df(), pd.DataFrame)

    def test_parse_not_empty(self):
        assert len(_get_parsed_df()) > 0

    def test_required_columns_exist(self):
        df = _get_parsed_df()
        for col in ["timestamp", "ip", "method", "path", "status",
                    "is_error", "is_auth_fail", "full_request"]:
            assert col in df.columns, f"Eksik sütun: {col}"

    def test_timestamp_is_datetime(self):
        assert pd.api.types.is_datetime64_any_dtype(_get_parsed_df()["timestamp"])

    def test_status_is_numeric(self):
        assert pd.api.types.is_integer_dtype(_get_parsed_df()["status"])

    def test_is_auth_fail_flags_only_401(self):
        df = _get_parsed_df()
        fail_rows = df[df["is_auth_fail"] == True]
        assert (fail_rows["status"] == 401).all()

    def test_is_error_flags_4xx_5xx(self):
        df = _get_parsed_df()
        err_rows = df[df["is_error"] == True]
        assert err_rows["status"].between(400, 599).all()

    def test_skips_invalid_lines(self):
        import tempfile
        content = (
            '192.168.1.1 - - [05/Mar/2026:08:00:01 +0300] "GET /ok HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\n'
            'bu-satir-tamamen-bozuk\n'
            '10.0.0.2 - - [05/Mar/2026:08:00:02 +0300] "POST /login HTTP/1.1" 401 128 "-" "curl/7"\n'
        )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
            f.write(content); tmp = f.name
        try:
            df = LogParser(tmp).parse()
            assert len(df) == 2, f"2 satır beklendi, {len(df)} geldi"
        finally:
            os.unlink(tmp)

    def test_stats_reset_on_second_parse(self):
        parser = LogParser(LOG_FILE)
        parser.parse()
        parser.parse()
        assert parser.stats["total"] < 200, "Stats katlandı!"

    def test_file_not_found_raises(self):
        with pytest.raises(FileNotFoundError):
            LogParser("/olmayan/dosya.log").parse()


# ─────────────────────────────────────────────────────────────
# TestDetectionEngine
# ─────────────────────────────────────────────────────────────

class TestDetectionEngine:

    def test_analyze_returns_dataframe(self):
        assert isinstance(_get_alerts_df(_get_parsed_df()), pd.DataFrame)

    def test_detects_at_least_one_attack(self):
        assert len(_get_alerts_df(_get_parsed_df())) > 0

    def test_required_alert_columns(self):
        df = _get_alerts_df(_get_parsed_df())
        for col in ["timestamp", "source_ip", "attack_type",
                    "severity", "rule_id", "description", "evidence"]:
            assert col in df.columns, f"Eksik sütun: {col}"

    def test_severity_values_valid(self):
        df = _get_alerts_df(_get_parsed_df())
        assert set(df["severity"].unique()).issubset({"critical","high","medium","low"})

    def test_detects_sql_injection(self):
        result = DetectionEngine().analyze(_make_sqli_df())
        assert not result.empty
        assert "SQL Injection" in result["attack_type"].values

    def test_detects_brute_force(self):
        result = DetectionEngine().analyze(_make_brute_force_df())
        assert "Brute Force" in result["attack_type"].values

    def test_brute_force_no_duplicate(self):
        result = DetectionEngine().analyze(_make_brute_force_df())
        bf = result[result["attack_type"] == "Brute Force"]
        assert len(bf) <= 1, f"Tekrarlı BF olayı: {len(bf)}"

    def test_empty_df_returns_empty(self):
        result = DetectionEngine().analyze(pd.DataFrame())
        assert result.empty

    def test_clean_traffic_no_rule_hit(self):
        """Temiz GET /index.html isteği kural tabanlı saldırı üretmemeli."""
        df     = pd.DataFrame([_make_minimal_row()])
        result = DetectionEngine().analyze(df)
        if result.empty or "rule_id" not in result.columns:
            return  # Hiç tespit yok — temiz
        bad = result[result["rule_id"].str.startswith(("SQLI","PATH","XSS","CMD","LFI"))]
        assert bad.empty, f"False positive: {bad['attack_type'].tolist()}"

    def test_rules_loaded(self):
        assert DetectionEngine().rule_count >= 5

    def test_results_sorted_descending(self):
        df = _get_alerts_df(_get_parsed_df())
        if len(df) > 1:
            ts = df["timestamp"].tolist()
            assert ts == sorted(ts, reverse=True)


# ─────────────────────────────────────────────────────────────
# TestDetectionEvent
# ─────────────────────────────────────────────────────────────

class TestDetectionEvent:

    def test_to_dict_has_all_keys(self):
        event = DetectionEvent(
            timestamp="2026-01-01", source_ip="1.2.3.4",
            attack_type="Test", severity="high",
            description="desc", evidence="ev", rule_id="T001",
        )
        d = event.to_dict()
        for key in ["timestamp","source_ip","attack_type","severity",
                    "description","evidence","rule_id","ai_summary"]:
            assert key in d, f"Eksik anahtar: {key}"

    def test_evidence_truncated_at_120(self):
        long_ev = "A" * 200
        event   = DetectionEvent(
            timestamp="2026-01-01", source_ip="1.2.3.4",
            attack_type="T", severity="low",
            description="d", evidence=long_ev, rule_id="T001",
        )
        assert len(event.to_dict()["evidence"]) <= 120


# ─────────────────────────────────────────────────────────────
# TestMLEngine
# ─────────────────────────────────────────────────────────────

class TestMLEngine:

    def test_detect_returns_dataframe(self):
        assert isinstance(MLAnomalyDetector().detect(_get_parsed_df()), pd.DataFrame)

    def test_anomaly_score_column_exists(self):
        result = MLAnomalyDetector().detect(_get_parsed_df())
        if not result.empty:
            assert "anomaly_score" in result.columns

    def test_anomaly_ratio_reasonable(self):
        df     = _get_parsed_df()
        result = MLAnomalyDetector().detect(df)
        ratio  = len(result) / len(df)
        assert 0.01 <= ratio <= 0.30, f"Anomali oranı: {ratio:.2%}"

    def test_too_few_rows_returns_empty(self):
        tiny = pd.DataFrame([_make_minimal_row()])
        assert MLAnomalyDetector().detect(tiny).empty

    def test_anomalies_to_events_columns(self):
        df        = _get_parsed_df()
        detector  = MLAnomalyDetector()
        anomalies = detector.detect(df)
        if anomalies.empty:
            return
        events = detector.anomalies_to_events(anomalies)
        for col in ["timestamp","source_ip","attack_type","severity","rule_id"]:
            assert col in events.columns

    def test_ml_rule_id_is_ml001(self):
        df        = _get_parsed_df()
        detector  = MLAnomalyDetector()
        anomalies = detector.detect(df)
        if anomalies.empty:
            return
        events = detector.anomalies_to_events(anomalies)
        assert (events["rule_id"] == "ML_001").all()


# ─────────────────────────────────────────────────────────────
# TestNotifier
# ─────────────────────────────────────────────────────────────

class TestNotifier:

    def test_alert_message_contains_ip(self):
        msg = AlertMessage(_make_sample_alerts())
        assert "1.2.3.4" in msg.to_plain_text()

    def test_alert_message_html_valid(self):
        html = AlertMessage(_make_sample_alerts()).to_html()
        assert "<html>" in html and "critical" in html.lower()

    def test_alert_message_counts(self):
        msg = AlertMessage(_make_sample_alerts())
        assert msg.event_count == 2
        assert msg.critical    == 1
        assert msg.high        == 1

    def test_manager_instantiates(self):
        assert NotificationManager() is not None

    def test_no_send_when_all_low(self):
        low_df  = _make_sample_alerts().copy()
        low_df["severity"] = "low"
        manager = NotificationManager()
        sent    = manager.notify_if_critical(low_df)
        assert sent == 0

    def test_no_send_on_empty_df(self):
        assert NotificationManager().notify_if_critical(pd.DataFrame()) == 0


# ─────────────────────────────────────────────────────────────
# TestAttackPatterns
# ─────────────────────────────────────────────────────────────

class TestAttackPatterns:

    def _load(self):
        with open(PATTERNS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    def test_valid_json(self):
        assert isinstance(self._load(), dict)

    def test_patterns_key_exists(self):
        assert "patterns" in self._load()

    def test_minimum_5_rules(self):
        assert len(self._load()["patterns"]) >= 5

    def test_required_fields(self):
        for rule in self._load()["patterns"]:
            for field in ["id","name","severity","description","regex"]:
                assert field in rule, f"Kural {rule.get('id','?')}: eksik '{field}'"

    def test_all_regex_compile(self):
        for rule in self._load()["patterns"]:
            try:
                re.compile(rule["regex"], re.IGNORECASE)
            except re.error as e:
                pytest.fail(f"Kural {rule['id']} geçersiz regex: {e}")

    def test_valid_severity_values(self):
        valid = {"critical","high","medium","low"}
        for rule in self._load()["patterns"]:
            assert rule["severity"] in valid

    def test_unique_ids(self):
        ids = [r["id"] for r in self._load()["patterns"]]
        assert len(ids) == len(set(ids)), "Tekrarlı ID!"

    def test_sqli_catches_union_select(self):
        sqli = next(r for r in self._load()["patterns"] if r["id"] == "SQLI_001")
        assert re.compile(sqli["regex"], re.I).search("UNION SELECT username FROM users")

    def test_path_traversal_catches_dotdot(self):
        path = next(r for r in self._load()["patterns"] if r["id"] == "PATH_001")
        assert re.compile(path["regex"], re.I).search("../../../../etc/passwd")


# ─────────────────────────────────────────────────────────────
# Doğrudan Çalıştırma: python tests/test_detection.py
# ─────────────────────────────────────────────────────────────


# ─────────────────────────────────────────────────────────────
# 7. Saldırı Pattern Tespiti — Her kural için birim testleri
# ─────────────────────────────────────────────────────────────

class TestAttackPatternDetections:
    """Her saldırı kuralının tetiklendiğini doğrular."""

    def _engine(self):
        return DetectionEngine()

    def _df_for_path(self, path, status=200, ua="Mozilla/5.0", ip="1.2.3.4"):
        now = pd.Timestamp.now(tz="UTC")
        return pd.DataFrame([{
            "ip": ip, "method": "GET", "path": path,
            "status": status, "size": 100,
            "user_agent": ua, "referer": "-",
            "timestamp": now, "hour": now.hour,
            "is_error": status >= 400,
            "is_auth_fail": status == 401,
            "full_request": path + " " + ua,
            "time": now.strftime("%d/%b/%Y:%H:%M:%S +0000"),
            "ident": "-", "user": "-",
        }])

    def _rule_hit(self, df, rule_prefix):
        alerts = self._engine().analyze(df)
        if alerts.empty:
            return False
        return alerts["rule_id"].str.startswith(rule_prefix).any()

    def test_sqli_union_select(self):
        df = self._df_for_path("/page?id=1 UNION SELECT username,password FROM users--")
        assert self._rule_hit(df, "SQLI"), "UNION SELECT tespiti basarisiz"

    def test_sqli_in_user_agent(self):
        df = self._df_for_path("/index.php", ua="sqlmap/1.5 UNION SELECT 1,2,3--")
        assert self._rule_hit(df, "SQLI"), "UA icindeki SQLi tespiti basarisiz"

    def test_xss_script_tag(self):
        df = self._df_for_path("/search?q=<script>alert(1)</script>")
        assert self._rule_hit(df, "XSS"), "<script> XSS tespiti basarisiz"

    def test_xss_onerror(self):
        df = self._df_for_path("/img?src=x onerror=alert(document.cookie)")
        assert self._rule_hit(df, "XSS"), "onerror XSS tespiti basarisiz"

    def test_path_traversal_dotdot(self):
        df = self._df_for_path("/files/../../../etc/passwd")
        assert self._rule_hit(df, "PATH"), "../ path traversal tespiti basarisiz"

    def test_path_traversal_encoded(self):
        df = self._df_for_path("/files/%2e%2e/%2e%2e/etc/shadow")
        assert self._rule_hit(df, "PATH"), "URL-encoded path traversal basarisiz"

    def test_lfi_etc_passwd(self):
        df = self._df_for_path("/page?file=/etc/passwd")
        result = self._rule_hit(df, "LFI") or self._rule_hit(df, "PATH")
        assert result, "/etc/passwd LFI tespiti basarisiz"

    def test_cmd_injection_semicolon(self):
        df = self._df_for_path("/exec?cmd=ls;cat+/etc/passwd")
        assert self._rule_hit(df, "CMD"), "Semicolon cmd injection basarisiz"

    def test_rce_eval(self):
        df = self._df_for_path("/vuln.php?code=eval(base64_decode('dGVzdA=='))")
        result = self._rule_hit(df, "RCE") or self._rule_hit(df, "CMD")
        assert result, "eval() RCE tespiti basarisiz"

    def test_ssrf_169_254(self):
        df = self._df_for_path("/fetch?url=http://169.254.169.254/latest/meta-data/")
        assert self._rule_hit(df, "SSRF"), "AWS metadata SSRF tespiti basarisiz"

    def test_scanner_nikto_ua(self):
        df = self._df_for_path("/", ua="Nikto/2.1.6")
        assert self._rule_hit(df, "SCAN"), "Nikto scanner UA tespiti basarisiz"

    def test_sensitive_file_git(self):
        df = self._df_for_path("/.git/config")
        result = (self._rule_hit(df, "BACKUP") or self._rule_hit(df, "CONFIG")
                  or self._rule_hit(df, "SENS"))
        assert result, ".git/config tespiti basarisiz"

    def test_sensitive_file_env(self):
        df = self._df_for_path("/.env")
        result = (self._rule_hit(df, "BACKUP") or self._rule_hit(df, "CONFIG")
                  or self._rule_hit(df, "SENS"))
        assert result, ".env tespiti basarisiz"

    def test_clean_url_no_false_positive(self):
        df = self._df_for_path("/api/v1/products?category=electronics&page=2")
        alerts = self._engine().analyze(df)
        rule_alerts = alerts[~alerts["rule_id"].str.startswith("ML")] if not alerts.empty else alerts
        assert rule_alerts.empty, f"Temiz URL icin yanlis alarm: {rule_alerts['rule_id'].tolist() if not rule_alerts.empty else []}"


# ─────────────────────────────────────────────────────────────
# 8. Entegrasyon Testi — Uctan uca pipeline dogrulamasi
# ─────────────────────────────────────────────────────────────

class TestIntegration:
    """LogParser -> DetectionEngine -> SentinelDB tam pipeline."""

    def _get_db(self):
        import tempfile
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp.close()
        from core.database import SentinelDB
        return SentinelDB(tmp.name)

    def test_full_pipeline_log_to_db(self):
        df_parsed = _get_parsed_df()
        alerts    = DetectionEngine().analyze(df_parsed)
        db        = self._get_db()
        if not alerts.empty:
            saved = db.save_alerts(alerts)
            assert saved > 0, "DB'ye hic alert kaydedilemedi"
            retrieved = db.get_alerts(limit=100, days=365)  # sample log ~60+ days old
            assert not retrieved.empty, "DB'den alert alinamadi"
            assert "source_ip" in retrieved.columns

    def test_duplicate_run_no_db_growth(self):
        df_parsed = _get_parsed_df()
        alerts    = DetectionEngine().analyze(df_parsed)
        if alerts.empty:
            return
        db     = self._get_db()
        saved1 = db.save_alerts(alerts)
        saved2 = db.save_alerts(alerts)
        assert saved2 == 0, f"Duplicate alert kaydedildi: {saved2}"

    def test_alert_schema_has_required_columns(self):
        df_parsed = _get_parsed_df()
        alerts    = DetectionEngine().analyze(df_parsed)
        if alerts.empty:
            return
        required = {"timestamp", "source_ip", "attack_type",
                    "severity", "description", "evidence", "rule_id"}
        missing = required - set(alerts.columns)
        assert not missing, f"Eksik sutunlar: {missing}"

    def test_severity_values_are_valid(self):
        df_parsed = _get_parsed_df()
        alerts    = DetectionEngine().analyze(df_parsed)
        if alerts.empty:
            return
        valid = {"low", "medium", "high", "critical"}
        invalid = set(alerts["severity"].unique()) - valid
        assert not invalid, f"Gecersiz severity: {invalid}"

    def test_ml_plus_rules_sort_order(self):
        """BUG #T1 Regresyon: ML sonrasi sirala bozulmamali."""
        df_parsed = _get_parsed_df()
        alerts    = DetectionEngine().analyze(df_parsed)
        if len(alerts) < 2 or "timestamp" not in alerts.columns:
            return
        ts = alerts["timestamp"].dropna()
        if len(ts) < 2:
            return
        for i in range(len(ts) - 1):
            assert ts.iloc[i] >= ts.iloc[i + 1], (
                f"Siralama bozuk @ {i}: {ts.iloc[i]} < {ts.iloc[i+1]}"
            )

if __name__ == "__main__":
    import logging
    logging.disable(logging.CRITICAL)  # Test sırasında log çıktısını sustur

    passed = 0; failed = 0; skipped = 0

    def run(name, fn):
        global passed, failed, skipped
        try:
            fn()
            print(f"  ✅ {name}")
            passed += 1
        except _SkipTest as e:
            print(f"  ⏭  {name}: SKIP")
            skipped += 1
        except Exception as e:
            print(f"  ❌ {name}: {e}")
            failed += 1

    # Sınıf örnekleri
    tl = TestLogParser()
    td = TestDetectionEngine()
    te = TestDetectionEvent()
    tm = TestMLEngine()
    tn = TestNotifier()
    tp = TestAttackPatterns()

    print("\n── TestLogParser ─────────────────────────────")
    run("parse_returns_dataframe",      tl.test_parse_returns_dataframe)
    run("parse_not_empty",              tl.test_parse_not_empty)
    run("required_columns_exist",       tl.test_required_columns_exist)
    run("timestamp_is_datetime",        tl.test_timestamp_is_datetime)
    run("status_is_numeric",            tl.test_status_is_numeric)
    run("is_auth_fail_flags_only_401",  tl.test_is_auth_fail_flags_only_401)
    run("is_error_flags_4xx_5xx",       tl.test_is_error_flags_4xx_5xx)
    run("skips_invalid_lines",          tl.test_skips_invalid_lines)
    run("stats_reset_on_second_parse",  tl.test_stats_reset_on_second_parse)
    run("file_not_found_raises",        tl.test_file_not_found_raises)

    print("\n── TestDetectionEngine ───────────────────────")
    run("analyze_returns_dataframe",    td.test_analyze_returns_dataframe)
    run("detects_at_least_one_attack",  td.test_detects_at_least_one_attack)
    run("required_alert_columns",       td.test_required_alert_columns)
    run("severity_values_valid",        td.test_severity_values_valid)
    run("detects_sql_injection",        td.test_detects_sql_injection)
    run("detects_brute_force",          td.test_detects_brute_force)
    run("brute_force_no_duplicate",     td.test_brute_force_no_duplicate)
    run("empty_df_returns_empty",       td.test_empty_df_returns_empty)
    run("clean_traffic_no_rule_hit",    td.test_clean_traffic_no_rule_hit)
    run("rules_loaded",                 td.test_rules_loaded)
    run("results_sorted_descending",    td.test_results_sorted_descending)

    print("\n── TestDetectionEvent ────────────────────────")
    run("to_dict_has_all_keys",         te.test_to_dict_has_all_keys)
    run("evidence_truncated_at_120",    te.test_evidence_truncated_at_120)

    print("\n── TestMLEngine ──────────────────────────────")
    run("detect_returns_dataframe",     tm.test_detect_returns_dataframe)
    run("anomaly_score_column_exists",  tm.test_anomaly_score_column_exists)
    run("anomaly_ratio_reasonable",     tm.test_anomaly_ratio_reasonable)
    run("too_few_rows_returns_empty",   tm.test_too_few_rows_returns_empty)
    run("anomalies_to_events_columns",  tm.test_anomalies_to_events_columns)
    run("ml_rule_id_is_ml001",          tm.test_ml_rule_id_is_ml001)

    print("\n── TestNotifier ──────────────────────────────")
    run("alert_message_contains_ip",    tn.test_alert_message_contains_ip)
    run("alert_message_html_valid",     tn.test_alert_message_html_valid)
    run("alert_message_counts",         tn.test_alert_message_counts)
    run("manager_instantiates",         tn.test_manager_instantiates)
    run("no_send_when_all_low",         tn.test_no_send_when_all_low)
    run("no_send_on_empty_df",          tn.test_no_send_on_empty_df)

    print("\n── TestAttackPatterns ────────────────────────")
    run("valid_json",                   tp.test_valid_json)
    run("patterns_key_exists",          tp.test_patterns_key_exists)
    run("minimum_5_rules",              tp.test_minimum_5_rules)
    run("required_fields",              tp.test_required_fields)
    run("all_regex_compile",            tp.test_all_regex_compile)
    run("valid_severity_values",        tp.test_valid_severity_values)
    run("unique_ids",                   tp.test_unique_ids)
    run("sqli_catches_union_select",    tp.test_sqli_catches_union_select)
    run("path_traversal_catches_dotdot",tp.test_path_traversal_catches_dotdot)


    print("\n-- TestAttackPatternDetections ---------------")
    ta = TestAttackPatternDetections()
    run("sqli_union_select",            ta.test_sqli_union_select)
    run("sqli_in_user_agent",           ta.test_sqli_in_user_agent)
    run("xss_script_tag",               ta.test_xss_script_tag)
    run("xss_onerror",                  ta.test_xss_onerror)
    run("path_traversal_dotdot",        ta.test_path_traversal_dotdot)
    run("path_traversal_encoded",       ta.test_path_traversal_encoded)
    run("lfi_etc_passwd",               ta.test_lfi_etc_passwd)
    run("cmd_injection_semicolon",      ta.test_cmd_injection_semicolon)
    run("rce_eval",                     ta.test_rce_eval)
    run("ssrf_169_254",                 ta.test_ssrf_169_254)
    run("scanner_nikto_ua",             ta.test_scanner_nikto_ua)
    run("sensitive_file_git",           ta.test_sensitive_file_git)
    run("sensitive_file_env",           ta.test_sensitive_file_env)
    run("clean_url_no_false_positive",  ta.test_clean_url_no_false_positive)

    print("\n-- TestIntegration ---------------------------")
    ti = TestIntegration()
    run("full_pipeline_log_to_db",      ti.test_full_pipeline_log_to_db)
    run("duplicate_run_no_db_growth",   ti.test_duplicate_run_no_db_growth)
    run("alert_schema_has_required",    ti.test_alert_schema_has_required_columns)
    run("severity_values_are_valid",    ti.test_severity_values_are_valid)
    run("ml_plus_rules_sort_order",     ti.test_ml_plus_rules_sort_order)

    print(f"""
══════════════════════════════════════════
  ✅ Geçen     : {passed}
  ❌ Başarısız : {failed}
  ⏭  Atlanan   : {skipped}
  📊 Toplam   : {passed + failed + skipped}
══════════════════════════════════════════""")

    sys.exit(0 if failed == 0 else 1)