"""
tests/test_modules.py — reporter.py, auth.py, watcher.py test coverage
"""

import os
import sys
import hashlib
import tempfile
import time
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pandas as pd
import pytest

# Project root in path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


# ═════════════════════════════════════════════════════════════
# Tests: dashboard/auth.py
# ═════════════════════════════════════════════════════════════

class TestAuthPBKDF2:
    """PBKDF2 hash/verify mantığını test eder."""

    def setup_method(self):
        from dashboard.auth import _pbkdf2_hash, _sha256_hash, _verify_password, hash_password
        self._pbkdf2_hash    = _pbkdf2_hash
        self._sha256_hash    = _sha256_hash
        self._verify_password = _verify_password
        self.hash_password   = hash_password

    def test_pbkdf2_format(self):
        h = self._pbkdf2_hash("testpass")
        assert h.startswith("pbkdf2:sha256:"), f"Expected pbkdf2 prefix, got: {h[:30]}"

    def test_pbkdf2_has_five_parts(self):
        h = self._pbkdf2_hash("testpass")
        parts = h.split(":")
        assert len(parts) == 5, f"Expected 5 parts, got: {len(parts)}"

    def test_pbkdf2_different_salts(self):
        """Her hash çağrısı farklı salt üretmeli (rainbow table dayanıklılığı)."""
        h1 = self._pbkdf2_hash("testpass")
        h2 = self._pbkdf2_hash("testpass")
        assert h1 != h2, "Same password should yield different hashes (different salts)"

    def test_verify_correct_password(self):
        h = self._pbkdf2_hash("mypassword")
        assert self._verify_password("mypassword", h) is True

    def test_verify_wrong_password(self):
        h = self._pbkdf2_hash("mypassword")
        assert self._verify_password("wrongpass", h) is False

    def test_verify_empty_password(self):
        h = self._pbkdf2_hash("somepass")
        assert self._verify_password("", h) is False

    def test_backward_compat_sha256(self):
        """Eski SHA-256 hash'ler de doğrulanabilmeli."""
        old_hash = hashlib.sha256("oldpass".encode()).hexdigest()
        assert self._verify_password("oldpass", old_hash) is True

    def test_backward_compat_sha256_wrong(self):
        old_hash = hashlib.sha256("oldpass".encode()).hexdigest()
        assert self._verify_password("wrong", old_hash) is False

    def test_verify_garbage_hash(self):
        assert self._verify_password("anything", "not-a-valid-hash") is False

    def test_verify_empty_hash(self):
        assert self._verify_password("anything", "") is False

    def test_hash_password_public_api(self):
        h = self.hash_password("publictest")
        assert h.startswith("pbkdf2:sha256:")
        assert self._verify_password("publictest", h)

    def test_custom_salt(self):
        """Aynı şifre + aynı salt → aynı hash (deterministic)."""
        h1 = self._pbkdf2_hash("pass", salt="fixedsalt123")
        h2 = self._pbkdf2_hash("pass", salt="fixedsalt123")
        assert h1 == h2


class TestServerSideRateLimit:
    """Server-side brute force tracker test."""

    def setup_method(self):
        # Clear tracker before each test
        from dashboard import auth as auth_mod
        auth_mod._server_tracker.clear()
        self.auth = auth_mod

    def test_no_lockout_initially(self):
        locked, remaining = self.auth._server_is_locked("client_x")
        assert not locked
        assert remaining == 0

    def test_lockout_after_max_attempts(self):
        for _ in range(self.auth._MAX_ATTEMPTS):
            self.auth._server_record_attempt("client_y", success=False)
        locked, remaining = self.auth._server_is_locked("client_y")
        assert locked
        assert remaining > 0

    def test_success_resets_counter(self):
        for _ in range(3):
            self.auth._server_record_attempt("client_z", success=False)
        self.auth._server_record_attempt("client_z", success=True)
        locked, _ = self.auth._server_is_locked("client_z")
        assert not locked

    def test_different_clients_independent(self):
        """Farklı client ID'leri bağımsız sayaçlara sahip olmalı."""
        for _ in range(self.auth._MAX_ATTEMPTS):
            self.auth._server_record_attempt("client_A", success=False)
        locked_a, _ = self.auth._server_is_locked("client_A")
        locked_b, _ = self.auth._server_is_locked("client_B")
        assert locked_a
        assert not locked_b


# ═════════════════════════════════════════════════════════════
# Tests: core/watcher.py
# ═════════════════════════════════════════════════════════════

class TestLogWatcher:
    """LogWatcher davranışlarını test eder."""

    @pytest.fixture
    def log_file(self, tmp_path):
        f = tmp_path / "test.log"
        f.write_text(
            '192.168.1.1 - - [01/Jan/2026:12:00:00 +0000] "GET /index HTTP/1.1" 200 1234\n'
        )
        return f

    def test_init_creates_engine(self, log_file):
        from core.watcher import LogWatcher
        cb = MagicMock()
        w = LogWatcher(log_file, callback=cb, poll_interval=1.0)
        assert w._engine is not None
        assert w._file_pos == 0   # seek_to_end not called yet (before start)

    def test_seek_to_end(self, log_file):
        from core.watcher import LogWatcher
        cb = MagicMock()
        w = LogWatcher(log_file, callback=cb, poll_interval=60.0)
        w._seek_to_end()
        assert w._file_pos == log_file.stat().st_size
        assert w._file_inode == log_file.stat().st_ino

    def test_seek_to_end_missing_file(self, tmp_path):
        from core.watcher import LogWatcher
        missing = tmp_path / "nonexistent.log"
        cb = MagicMock()
        w = LogWatcher(missing, callback=cb, poll_interval=60.0)
        w._seek_to_end()
        assert w._file_pos   == 0
        assert w._file_inode == 0

    def test_is_running_before_start(self, log_file):
        from core.watcher import LogWatcher
        cb = MagicMock()
        w = LogWatcher(log_file, callback=cb, poll_interval=60.0)
        assert not w.is_running

    def test_start_and_stop(self, log_file):
        from core.watcher import LogWatcher
        cb = MagicMock()
        w = LogWatcher(log_file, callback=cb, poll_interval=60.0)
        w.start()
        assert w.is_running
        w.stop()
        time.sleep(0.1)
        assert not w.is_running

    def test_no_double_start(self, log_file):
        from core.watcher import LogWatcher
        cb = MagicMock()
        w = LogWatcher(log_file, callback=cb, poll_interval=60.0)
        w.start()
        thread1 = w._thread
        w.start()   # second start should be ignored
        assert w._thread is thread1
        w.stop()

    def test_rotation_detected_by_size_shrink(self, log_file):
        """Boyut küçülünce (truncate) pozisyon sıfırlanmalı."""
        from core.watcher import LogWatcher
        cb = MagicMock()
        w = LogWatcher(log_file, callback=cb, poll_interval=60.0)
        w._seek_to_end()
        original_pos = w._file_pos
        assert original_pos > 0
        # Simulate truncation
        w._file_pos = original_pos + 1000
        # Now size < file_pos → rotation detected
        w._check_for_new_lines()
        assert w._file_pos < original_pos + 1000  # Reset happened

    def test_inode_tracking_after_seek(self, log_file):
        from core.watcher import LogWatcher
        cb = MagicMock()
        w = LogWatcher(log_file, callback=cb, poll_interval=60.0)
        w._seek_to_end()
        assert w._file_inode == log_file.stat().st_ino


class TestGetOrCreateWatcher:
    """get_or_create_watcher singleton davranışı."""

    def test_creates_watcher_in_session_state(self, tmp_path):
        from core.watcher import get_or_create_watcher
        log_file = tmp_path / "app.log"
        log_file.touch()
        session = {}
        w1 = get_or_create_watcher(str(log_file), session)
        w2 = get_or_create_watcher(str(log_file), session)
        assert w1 is w2  # Same instance returned

    def test_alert_queue_initialized(self, tmp_path):
        import queue
        from core.watcher import get_or_create_watcher
        log_file = tmp_path / "app.log"
        log_file.touch()
        session = {}
        get_or_create_watcher(str(log_file), session)
        assert "alert_queue" in session
        assert isinstance(session["alert_queue"], queue.Queue)


# ═════════════════════════════════════════════════════════════
# Tests: core/reporter.py
# ═════════════════════════════════════════════════════════════

@pytest.fixture
def sample_alert_df():
    return pd.DataFrame([
        {
            "timestamp":   pd.Timestamp("2026-03-01 10:00:00", tz="UTC"),
            "source_ip":   "1.2.3.4",
            "attack_type": "SQL Injection",
            "severity":    "critical",
            "description": "UNION SELECT saldırısı",
            "evidence":    "/login?id=1 UNION SELECT 1,2--",
            "rule_id":     "SQLI_001",
            "ai_summary":  "Kritik SQL Injection",
        },
        {
            "timestamp":   pd.Timestamp("2026-03-02 14:30:00", tz="UTC"),
            "source_ip":   "5.6.7.8",
            "attack_type": "XSS",
            "severity":    "high",
            "description": "Script injection",
            "evidence":    "/search?q=<script>alert(1)</script>",
            "rule_id":     "XSS_001",
            "ai_summary":  "",
        },
    ])


@pytest.fixture
def sample_summary():
    return {
        "total_alerts": 2,
        "critical": 1,
        "high": 1,
        "unique_ips": 2,
        "active_days": 2,
        "first_alert": "2026-03-01 10:00:00",
        "last_alert":  "2026-03-02 14:30:00",
    }


class TestReportGenerator:
    """ReportGenerator PDF ve Excel üretimini test eder."""

    def test_build_pdf_returns_bytes(self, sample_alert_df, sample_summary):
        try:
            from core.reporter import ReportGenerator
        except ImportError as e:
            pytest.skip(f"reportlab not installed: {e}")
        gen = ReportGenerator()
        result = gen.build_pdf(sample_alert_df, sample_summary, days=30)
        assert isinstance(result, bytes), "PDF should return bytes"
        assert len(result) > 100, "PDF bytes should be non-trivial"
        assert result[:4] == b"%PDF", "Result should be a valid PDF"

    def test_build_pdf_empty_df(self, sample_summary):
        try:
            from core.reporter import ReportGenerator
        except ImportError:
            pytest.skip("reportlab not installed")
        gen = ReportGenerator()
        result = gen.build_pdf(pd.DataFrame(), sample_summary, days=30)
        assert isinstance(result, bytes)
        assert result[:4] == b"%PDF"

    def test_build_excel_returns_bytes(self, sample_alert_df, sample_summary):
        try:
            from core.reporter import ReportGenerator
        except ImportError:
            pytest.skip("reportlab not installed")
        gen = ReportGenerator()
        result = gen.build_excel(sample_alert_df, sample_summary, days=30)
        assert isinstance(result, bytes)
        assert len(result) > 100
        # Excel magic bytes: PK zip header
        assert result[:2] == b"PK", "Excel should start with PK (ZIP)"

    def test_build_excel_with_daily_stats(self, sample_alert_df, sample_summary):
        try:
            from core.reporter import ReportGenerator
        except ImportError:
            pytest.skip("reportlab not installed")
        daily = pd.DataFrame([
            {"date": "2026-03-01", "total_alerts": 1, "critical": 1, "high": 0,
             "medium": 0, "low": 0, "unique_ips": 1, "top_attack": "SQL Injection"},
            {"date": "2026-03-02", "total_alerts": 1, "critical": 0, "high": 1,
             "medium": 0, "low": 0, "unique_ips": 1, "top_attack": "XSS"},
        ])
        gen = ReportGenerator()
        result = gen.build_excel(sample_alert_df, sample_summary,
                                  daily_df=daily, days=30)
        assert isinstance(result, bytes)
        assert result[:2] == b"PK"

    def test_build_pdf_no_crash_on_long_evidence(self, sample_summary):
        """Çok uzun evidence alanı PDF oluştururken crash'e yol açmamalı."""
        try:
            from core.reporter import ReportGenerator
        except ImportError:
            pytest.skip("reportlab not installed")
        df = pd.DataFrame([{
            "timestamp":   pd.Timestamp.now(tz="UTC"),
            "source_ip":   "1.2.3.4",
            "attack_type": "SQL Injection",
            "severity":    "critical",
            "description": "Test",
            "evidence":    "A" * 5000,  # Very long evidence
            "rule_id":     "TEST_001",
            "ai_summary":  "",
        }])
        gen = ReportGenerator()
        result = gen.build_pdf(df, sample_summary, days=30)
        assert result[:4] == b"%PDF"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
