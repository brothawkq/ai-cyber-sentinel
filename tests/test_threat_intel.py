"""
tests/test_threat_intel.py -- ThreatIntelClient Birim Testleri
==============================================================
Kapsam:
  - Özel IP tespiti (_is_private)
  - ThreatInfo dataclass özellikleri
  - LRU cache eviction (BUG #4 fix dogrulaması)
  - Cache TTL stale kontrolü
  - lookup() önbellekten dönüş
  - Graceful degradation (tüm sağlayıcılar başarısız)
"""

import sys, time, logging
from pathlib import Path
from unittest.mock import patch, MagicMock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
logging.disable(logging.CRITICAL)

from core.threat_intel import ThreatIntelClient, ThreatInfo, _is_private


class TestIsPrivate:
    def test_loopback(self):        assert _is_private("127.0.0.1")
    def test_rfc1918_10(self):      assert _is_private("10.0.0.1")
    def test_rfc1918_192168(self):  assert _is_private("192.168.1.100")
    def test_rfc1918_172_16(self):  assert _is_private("172.16.0.1")
    def test_rfc1918_172_31(self):  assert _is_private("172.31.255.255")
    def test_rfc1918_172_15(self):  assert not _is_private("172.15.0.1")   # 172.15 özel değil
    def test_rfc1918_172_32(self):  assert not _is_private("172.32.0.1")   # 172.32 özel değil
    def test_public_ip(self):       assert not _is_private("1.1.1.1")
    def test_public_ip2(self):      assert not _is_private("8.8.8.8")
    def test_ipv6_loopback(self):   assert _is_private("::1")
    def test_zero_addr(self):       assert _is_private("0.0.0.0")


class TestThreatInfo:

    def _info(self, score=0, country="", city="", isp="", reports=0, is_tor=False):
        return ThreatInfo(
            ip="1.2.3.4",
            abuse_score=score,
            country_code=country,
            city=city,
            isp=isp,
            total_reports=reports,
            is_tor=is_tor,
            success=True,
        )

    def test_risk_label_critical(self):
        assert "Kritik" in self._info(score=80).risk_label

    def test_risk_label_high(self):
        assert "Yüksek" in self._info(score=50).risk_label

    def test_risk_label_suspicious(self):
        assert "pheli" in self._info(score=20).risk_label   # "Şüpheli"

    def test_risk_label_clean(self):
        assert "Temiz" in self._info(score=0).risk_label

    def test_flag_emoji_valid(self):
        info = self._info(country="TR")
        assert info.flag_emoji != "🌐"   # Geçerli ülke kodu → bayrak emoji

    def test_flag_emoji_invalid_code(self):
        info = self._info(country="XX")
        # XX geçerli bayrak kodu değil ama hata fırlatmamalı
        assert isinstance(info.flag_emoji, str)

    def test_flag_emoji_empty_country(self):
        assert self._info(country="").flag_emoji == "🌐"

    def test_summary_badge_empty_when_no_success(self):
        info = ThreatInfo(ip="1.2.3.4", success=False)
        assert info.summary_badge == ""

    def test_summary_badge_includes_country(self):
        badge = self._info(country="DE", city="Berlin").summary_badge
        assert "DE" in badge

    def test_summary_badge_includes_tor_warning(self):
        badge = self._info(is_tor=True, country="RU").summary_badge
        assert "TOR" in badge

    def test_is_stale_fresh(self):
        info = ThreatInfo(ip="1.2.3.4", queried_at=time.time())
        assert not info.is_stale()

    def test_is_stale_old(self):
        info = ThreatInfo(ip="1.2.3.4", queried_at=time.time() - 90_000)
        assert info.is_stale()


class TestThreatIntelClient:

    def test_private_ip_returns_no_success(self):
        client = ThreatIntelClient()
        result = client.lookup("192.168.1.1")
        assert not result.success
        assert "zel" in result.error.lower()   # "Özel IP aralığı"

    def test_is_always_available(self):
        assert ThreatIntelClient().is_available() is True

    def test_cache_hit_on_second_lookup(self):
        """Aynı IP ikinci sorguda network çağrısı yapmadan önbellekten dönmeli."""
        client = ThreatIntelClient()
        mock_info = ThreatInfo(ip="1.2.3.4", success=True, queried_at=time.time())
        # Önbelleği manuel doldur
        client._cache_set("1.2.3.4", mock_info)
        with patch.object(client, '_query_all', side_effect=AssertionError("network cagrildi")) as m:
            result = client.lookup("1.2.3.4")
        assert result is mock_info   # Önbellekten geldi

    def test_stale_cache_triggers_new_query(self):
        """Süresi dolmuş önbellek yeni sorgu tetiklemeli."""
        client   = ThreatIntelClient()
        stale    = ThreatInfo(ip="9.9.9.9", success=True, queried_at=time.time() - 90_000)
        client._cache_set("9.9.9.9", stale)
        fresh    = ThreatInfo(ip="9.9.9.9", success=True, queried_at=time.time())
        with patch.object(client, '_query_all', return_value=fresh) as m:
            result = client.lookup("9.9.9.9")
        assert result is fresh   # Yeni sorgu sonucu

    def test_lru_eviction_max_cache_size(self):
        """
        LRU eviction dogrulaması (BUG #4 fix):
        _MAX_CACHE_SIZE aşılınca en eski girişler silinmeli.
        """
        client = ThreatIntelClient()
        limit  = client._MAX_CACHE_SIZE

        # Cache'i maksimumun 10 üstüne doldur
        for i in range(limit + 10):
            ip   = f"{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}.1"
            info = ThreatInfo(ip=ip, success=True, queried_at=time.time())
            client._cache_set(ip, info)

        assert len(client._cache) <= limit, (
            f"Cache {len(client._cache)} kayıt içeriyor, max {limit} olmalı"
        )

    def test_cache_stats_structure(self):
        stats = ThreatIntelClient().cache_stats()
        for key in ["total", "fresh", "stale", "abuseipdb_active"]:
            assert key in stats, f"Eksik anahtar: {key}"

    def test_lookup_batch_private_ips_skipped(self):
        client  = ThreatIntelClient()
        results = client.lookup_batch(["192.168.1.1", "10.0.0.1"])
        # Özel IP'ler lookup_batch içinde zaten filtreleniyor — sonuç boş dict olmalı
        assert len(results) == 0

    def test_enrich_dataframe_adds_columns(self):
        """enrich_dataframe() tehdit sütunlarını eklemiş olmalı."""
        import pandas as pd
        client = ThreatIntelClient()
        df = pd.DataFrame([{"source_ip": "192.168.1.1"}])   # özel IP — sorgulanmaz
        result = client.enrich_dataframe(df)
        for col in ["threat_score", "threat_country", "threat_city", "threat_badge"]:
            assert col in result.columns, f"Eksik sütun: {col}"

    def test_enrich_dataframe_empty_df(self):
        import pandas as pd
        result = ThreatIntelClient().enrich_dataframe(pd.DataFrame())
        assert result.empty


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

    print("\n-- TestIsPrivate ------------------------------------------")
    t1 = TestIsPrivate()
    for attr in [a for a in dir(t1) if a.startswith("test_")]:
        run(attr, getattr(t1, attr))

    print("\n-- TestThreatInfo ─────────────────────────────────────────")
    t2 = TestThreatInfo()
    for attr in [a for a in dir(t2) if a.startswith("test_")]:
        run(attr, getattr(t2, attr))

    print("\n-- TestThreatIntelClient ----------------------------------")
    t3 = TestThreatIntelClient()
    for attr in [a for a in dir(t3) if a.startswith("test_")]:
        run(attr, getattr(t3, attr))

    print(f"""
==========================================
  Gecen     : {passed}
  Basarisiz : {failed}
  Toplam    : {passed + failed}
==========================================""")

    import sys
    sys.exit(0 if failed == 0 else 1)
