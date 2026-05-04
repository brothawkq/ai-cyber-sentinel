"""
core/threat_intel.py — Tehdit İstihbaratı Modülü (Çoklu Sağlayıcı)
════════════════════════════════════════════════════════════════════
Sağlayıcı Zinciri (otomatik fallback):

  1. AbuseIPDB   — API key gerekli, ücretsiz planda 1000/gün
                   → abuse skoru, şikayet sayısı, TOR tespiti
  2. ip-api.com  — API key YOK, 45 istek/dakika, SÜRE SINIRI YOK
                   → ülke, şehir, ISP, org, timezone
  3. ipwho.is    — API key YOK, 10.000/ay, SÜRE SINIRI YOK
                   → ülke, şehir, ISP, org

Fallback Mantığı:
  - AbuseIPDB key varsa → abuse skoru al
  - ip-api.com ile coğrafi bilgileri tamamla (her zaman çalışır)
  - ip-api.com rate limit aşılırsa → ipwho.is'e geç
  - Tüm sağlayıcılar başarısızsa → boş ThreatInfo döner, sistem çökmez

TTL Önbellek:
  - Aynı IP 24 saat içinde tekrar sorgulanmaz
  - Günlük limit koruması için kritik

Kurulum:
  .env dosyasına ekle (opsiyonel):
    ABUSEIPDB_API_KEY=<key>   # https://www.abuseipdb.com/register
  ip-api.com ve ipwho.is için hiçbir şey gerekmiyor.
"""

import logging
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
logger = logging.getLogger(__name__)

# ── Önbellek TTL: 24 saat ─────────────────────────────────────
_CACHE_TTL_SEC = 86_400

# ── Özel IP aralıkları — sorgulanmaz ─────────────────────────
_PRIVATE_PREFIXES = (
    "10.", "192.168.", "127.",
    "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "0.0.0.0", "::1",
)


# ─────────────────────────────────────────────────────────────
# Veri Yapısı
# ─────────────────────────────────────────────────────────────

@dataclass
class ThreatInfo:
    """Bir IP adresi için birleştirilmiş tehdit istihbaratı."""
    ip:             str
    # AbuseIPDB verileri
    abuse_score:    int    = 0
    total_reports:  int    = 0
    last_reported:  str    = ""
    is_tor:         bool   = False
    # Coğrafi veriler (ip-api.com / ipwho.is)
    country_code:   str    = ""
    country_name:   str    = ""
    city:           str    = ""
    isp:            str    = ""
    org:            str    = ""
    # Meta
    providers_used: list   = field(default_factory=list)
    queried_at:     float  = field(default_factory=time.time)
    success:        bool   = False
    error:          str    = ""

    @property
    def risk_label(self) -> str:
        if self.abuse_score >= 80: return "🔴 Kritik"
        if self.abuse_score >= 50: return "🟠 Yüksek"
        if self.abuse_score >= 20: return "🟡 Şüpheli"
        if self.abuse_score >  0:  return "🟢 Düşük"
        return "⚪ Temiz"

    @property
    def flag_emoji(self) -> str:
        if len(self.country_code) != 2: return "🌐"
        try:
            return "".join(
                chr(0x1F1E6 + ord(c) - ord("A"))
                for c in self.country_code.upper()
            )
        except Exception:
            return "🌐"

    @property
    def summary_badge(self) -> str:
        if not self.success:
            return ""
        parts = []
        if self.abuse_score > 0:
            parts.append(self.risk_label)
        if self.country_code:
            parts.append(f"{self.flag_emoji} {self.country_code}")
        if self.city:
            parts.append(self.city)
        if self.isp:
            parts.append(self.isp[:30])
        if self.total_reports:
            parts.append(f"{self.total_reports} şikayet")
        if self.is_tor:
            parts.append("⚠️ TOR")
        return " · ".join(parts) if parts else ""

    def is_stale(self) -> bool:
        return (time.time() - self.queried_at) > _CACHE_TTL_SEC


# ─────────────────────────────────────────────────────────────
# Sağlayıcı Sınıfları
# ─────────────────────────────────────────────────────────────

class _AbuseIPDBProvider:
    """
    AbuseIPDB v2 API — abuse skoru ve şikayet geçmişi.
    Ücretsiz plan: 1000 istek/gün, maxAgeInDays maks 30.
    """
    URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: str):
        self._key = api_key

    def is_available(self) -> bool:
        return bool(self._key and len(self._key) > 10)

    def query(self, ip: str) -> dict | None:
        if not self.is_available():
            return None
        try:
            import requests
            resp = requests.get(
                self.URL,
                headers={"Key": self._key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": "30", "verbose": ""},
                timeout=5,
            )
            if resp.status_code == 429:
                logger.warning("AbuseIPDB: Günlük limit aşıldı")
                return None
            if resp.status_code == 401:
                logger.error("AbuseIPDB: Geçersiz API anahtarı")
                self._key = ""
                return None
            resp.raise_for_status()
            return resp.json().get("data", {})
        except Exception as e:
            logger.debug(f"AbuseIPDB hatası ({ip}): {e}")
            return None


class _IpApiProvider:
    """
    ip-api.com — Coğrafi bilgi + ISP.
    API key YOK. 45 istek/dakika. SÜRE SINIRI YOK.
    Batch endpoint: 100 IP'yi tek HTTP isteğiyle sorgular.
    """
    URL_SINGLE = "http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,query"
    URL_BATCH  = "http://ip-api.com/batch"

    def query(self, ip: str) -> dict | None:
        try:
            import requests
            resp = requests.get(
                self.URL_SINGLE.format(ip=ip), timeout=5
            )
            data = resp.json()
            return data if data.get("status") == "success" else None
        except Exception as e:
            logger.debug(f"ip-api.com hatası ({ip}): {e}")
            return None

    def query_batch(self, ips: list[str]) -> dict[str, dict]:
        """100'e kadar IP'yi tek istekte sorgular. {ip: veri} döner."""
        if not ips:
            return {}
        try:
            import requests
            results = {}
            for chunk in [ips[i:i+100] for i in range(0, len(ips), 100)]:
                resp = requests.post(
                    self.URL_BATCH,
                    json=[{"query": ip} for ip in chunk],
                    timeout=10,
                )
                for item in resp.json():
                    if item.get("status") == "success":
                        results[item["query"]] = item
            return results
        except Exception as e:
            logger.debug(f"ip-api.com batch hatası: {e}")
            return {}


class _IpWhoIsProvider:
    """
    ipwho.is — Coğrafi bilgi + ISP.
    API key YOK. 10.000 istek/ay. SÜRE SINIRI YOK.
    ip-api.com başarısız olunca devreye girer.
    """
    URL = "https://ipwho.is/{ip}"

    def query(self, ip: str) -> dict | None:
        try:
            import requests
            resp = requests.get(self.URL.format(ip=ip), timeout=5)
            data = resp.json()
            return data if data.get("success") else None
        except Exception as e:
            logger.debug(f"ipwho.is hatası ({ip}): {e}")
            return None


# ─────────────────────────────────────────────────────────────
# Ana Sınıf — Çoklu Sağlayıcı Orkestratörü
# ─────────────────────────────────────────────────────────────

class ThreatIntelClient:
    """
    Üç sağlayıcıyı otomatik yöneten tehdit istihbaratı istemcisi.

    AbuseIPDB key varsa    → abuse skoru + coğrafi bilgi
    AbuseIPDB key yoksa   → ip-api.com veya ipwho.is ile coğrafi bilgi
    Tüm sağlayıcı çökerse → boş ThreatInfo, sistem çalışmaya devam eder
    """

    # DÜZELTME (BUG #4): Önceki versiyon sınırsız büyüyen dict kullanıyordu.
    # Uzun süreli çalışmada her benzersiz IP ekleniyor, hiçbiri silinmiyordu.
    # Artık OrderedDict + LRU eviction ile maksimum 10.000 IP tutulur (~3 MB).
    _MAX_CACHE_SIZE = 10_000

    def __init__(self):
        import os
        self._abuse = _AbuseIPDBProvider(os.getenv("ABUSEIPDB_API_KEY", ""))
        self._ipapi = _IpApiProvider()
        self._ipwho = _IpWhoIsProvider()
        self._cache: OrderedDict[str, ThreatInfo] = OrderedDict()

    def is_available(self) -> bool:
        """Her zaman True — ip-api.com key gerektirmez."""
        return True

    def abuse_available(self) -> bool:
        return self._abuse.is_available()

    def _cache_set(self, ip: str, info: "ThreatInfo") -> None:
        """LRU eviction: cache dolunca en eski girişi sil."""
        if ip in self._cache:
            self._cache.move_to_end(ip)
        self._cache[ip] = info
        while len(self._cache) > self._MAX_CACHE_SIZE:
            self._cache.popitem(last=False)   # En eski (FIFO) sil

    def lookup(self, ip: str) -> ThreatInfo:
        if _is_private(ip):
            return ThreatInfo(ip=ip, success=False, error="Özel IP aralığı")
        cached = self._cache.get(ip)
        if cached and not cached.is_stale():
            self._cache.move_to_end(ip)   # LRU: son kullanılanı en sona taşı
            return cached
        result = self._query_all(ip)
        self._cache_set(ip, result)
        return result

    def lookup_batch(self, ips: list[str], max_queries: int = 20) -> dict[str, ThreatInfo]:
        """Toplu IP sorgusu — ip-api.com batch endpoint'i kullanır."""
        unique_ips = list(dict.fromkeys(
            ip for ip in ips if ip and not _is_private(str(ip))
        ))
        results: dict[str, ThreatInfo] = {}

        # Önbellekten karşıla
        miss_ips = []
        for ip in unique_ips:
            cached = self._cache.get(ip)
            if cached and not cached.is_stale():
                results[ip] = cached
            else:
                miss_ips.append(ip)

        if not miss_ips:
            return results

        # ip-api.com batch (tek HTTP isteği = tüm IP'ler)
        geo_map: dict[str, dict] = {}
        try:
            geo_map = self._ipapi.query_batch(miss_ips[:max_queries])
        except Exception as e:
            # DÜZELTME: Sessiz pass → hata loglanıyor
            logger.warning(f"ip-api.com batch sorgusu başarısız ({type(e).__name__}: {e}), ipwho.is fallback'e geçiliyor")

        # Her IP için sonucu birleştir
        abuse_count = 0
        for ip in miss_ips[:max_queries]:
            info = ThreatInfo(ip=ip)

            if ip in geo_map:
                self._apply_ipapi(info, geo_map[ip])
                info.providers_used.append("ip-api.com")
            else:
                # ip-api.com başarısızsa ipwho.is dene
                ipwho_data = self._ipwho.query(ip)
                if ipwho_data:
                    self._apply_ipwho(info, ipwho_data)
                    info.providers_used.append("ipwho.is")

            # AbuseIPDB (opsiyonel, limiti koru)
            if self._abuse.is_available() and abuse_count < max_queries:
                abuse_data = self._abuse.query(ip)
                if abuse_data:
                    self._apply_abuse(info, abuse_data)
                    info.providers_used.append("abuseipdb")
                    abuse_count += 1

            info.success = bool(info.providers_used)
            self._cache_set(ip, info)  # LRU eviction korumalı
            results[ip] = info

        logger.info(
            f"ThreatIntel batch: {len(miss_ips)} IP | "
            f"geo(ip-api)={len(geo_map)} | abuse={abuse_count}"
        )
        return results

    def enrich_dataframe(self, df) -> object:
        """DataFrame'e tehdit istihbaratı sütunları ekler."""
        import pandas as pd

        if df.empty or "source_ip" not in df.columns:
            return df

        result = df.copy()
        for col in ["threat_score", "threat_reports"]:
            result[col] = 0
        for col in ["threat_country", "threat_city", "threat_isp",
                    "threat_label", "threat_badge", "threat_sources"]:
            result[col] = ""

        unique_ips = [
            ip for ip in result["source_ip"].unique()
            if ip and not _is_private(str(ip))
        ]
        if not unique_ips:
            return result

        intel_map = self.lookup_batch(unique_ips)

        for ip, info in intel_map.items():
            if not info.success:
                continue
            mask = result["source_ip"] == ip
            result.loc[mask, "threat_score"]   = info.abuse_score
            result.loc[mask, "threat_country"] = f"{info.flag_emoji} {info.country_code}" if info.country_code else ""
            result.loc[mask, "threat_city"]    = info.city
            result.loc[mask, "threat_isp"]     = info.isp[:40] if info.isp else ""
            result.loc[mask, "threat_reports"] = info.total_reports
            result.loc[mask, "threat_label"]   = info.risk_label if info.abuse_score > 0 else ""
            result.loc[mask, "threat_badge"]   = info.summary_badge
            result.loc[mask, "threat_sources"] = ", ".join(info.providers_used)

        enriched = (result["threat_badge"] != "").sum()
        logger.info(f"ThreatIntel: {enriched}/{len(df)} uyarı zenginleştirildi")
        return result

    def cache_stats(self) -> dict:
        total = len(self._cache)
        fresh = sum(1 for v in self._cache.values() if not v.is_stale())
        return {
            "total": total, "fresh": fresh, "stale": total - fresh,
            "abuseipdb_active": self._abuse.is_available(),
        }

    # ── Veri Uygulama Yardımcıları ────────────────────────────

    def _query_all(self, ip: str) -> ThreatInfo:
        info = ThreatInfo(ip=ip)
        ipapi_data = self._ipapi.query(ip)
        if ipapi_data:
            self._apply_ipapi(info, ipapi_data)
            info.providers_used.append("ip-api.com")
        else:
            ipwho_data = self._ipwho.query(ip)
            if ipwho_data:
                self._apply_ipwho(info, ipwho_data)
                info.providers_used.append("ipwho.is")

        if self._abuse.is_available():
            abuse_data = self._abuse.query(ip)
            if abuse_data:
                self._apply_abuse(info, abuse_data)
                info.providers_used.append("abuseipdb")

        info.success = bool(info.providers_used)
        if not info.success:
            info.error = "Tüm sağlayıcılar başarısız"
        return info

    @staticmethod
    def _apply_ipapi(info: ThreatInfo, data: dict) -> None:
        info.country_code = data.get("countryCode", "")
        info.country_name = data.get("country", "")
        info.city         = data.get("city", "")
        info.isp          = data.get("isp", "") or data.get("org", "")

    @staticmethod
    def _apply_ipwho(info: ThreatInfo, data: dict) -> None:
        info.country_code = data.get("country_code", "")
        info.country_name = data.get("country", "")
        info.city         = data.get("city", "")
        conn              = data.get("connection", {}) or {}
        info.isp          = conn.get("isp", "") or conn.get("org", "")

    @staticmethod
    def _apply_abuse(info: ThreatInfo, data: dict) -> None:
        info.abuse_score   = int(data.get("abuseConfidenceScore", 0))
        info.total_reports = int(data.get("totalReports", 0))
        info.last_reported = data.get("lastReportedAt", "") or ""
        info.is_tor        = bool(data.get("isTor", False))
        if not info.country_code:
            info.country_code = data.get("countryCode", "")
        if not info.isp:
            info.isp = data.get("isp", "")


# ─────────────────────────────────────────────────────────────
# Yardımcı
# ─────────────────────────────────────────────────────────────

def _is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in _PRIVATE_PREFIXES)


# ─────────────────────────────────────────────────────────────
# Hızlı Test: python core/threat_intel.py
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import logging
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s | %(name)s | %(message)s")

    client = ThreatIntelClient()
    print(f"AbuseIPDB aktif : {client.abuse_available()}")
    print(f"Geo (süresiz)   : Her zaman aktif (ip-api.com + ipwho.is)\n")

    test_ips = [
        "198.51.100.77",   # Sample log'daki saldırgan
        "91.210.45.33",    # Sample log'daki Nikto tarayıcı
        "1.1.1.1",         # Cloudflare DNS — temiz
        "192.168.1.1",     # Özel ağ — sorgulanmaz
    ]

    print("─" * 65)
    for ip in test_ips:
        info = client.lookup(ip)
        if info.success:
            print(f"  {ip:<20} {info.summary_badge or '(veri yok)'}")
            print(f"  {'':20} Kaynak: {', '.join(info.providers_used)}")
        else:
            print(f"  {ip:<20} ⏭  {info.error}")
        print()

    print(f"Önbellek: {client.cache_stats()}")