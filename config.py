"""
config.py — Merkezi Konfigürasyon Modülü
─────────────────────────────────────────
Tüm ayarlar tek bir yerden yönetilir.
Değer değiştirmek için sadece bu dosyaya bakman yeterli.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# .env dosyasını yükle (varsa)
load_dotenv()

# ── Dizin Yapısı ──────────────────────────────────────────────
BASE_DIR      = Path(__file__).resolve().parent
DATA_DIR      = BASE_DIR / "data"
LOG_FILE      = DATA_DIR / "sample_access.log"
PATTERNS_FILE = DATA_DIR / "attack_patterns.json"
DB_FILE       = DATA_DIR / "sentinel.db"     # SQLite kalıcı depolama

# ── Log Ayrıştırma ────────────────────────────────────────────
# Nginx Combined Log Format için regex deseni
# Örnek satır:
# 192.168.1.1 - frank [10/Oct/2024:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326
LOG_PATTERN = (
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+'          # IP adresi
    r'(?P<ident>\S+)\s+'                             # Kimlik (genelde -)
    r'(?P<user>\S+)\s+'                              # Kullanıcı adı
    r'\[(?P<time>[^\]]+)\]\s+'                       # Zaman damgası
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'   # HTTP method + path
    r'(?P<status>\d{3})\s+'                          # HTTP durum kodu
    r'(?P<size>\S+)'                                 # Yanıt boyutu
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?' # Referer + User-Agent (opsiyonel)
)

# ── Tespit Motorı Eşikleri ────────────────────────────────────
BRUTE_FORCE_THRESHOLD = 10   # Aynı IP'den N dakikada bu kadar 401 = saldırı
BRUTE_FORCE_WINDOW_MIN = 5   # Zaman penceresi (dakika)
SCAN_THRESHOLD = 20          # Aynı IP'den N dakikada bu kadar istek = tarama

# ── Credential Stuffing Tespiti ───────────────────────────────
# N farklı IP aynı login endpoint'ine bu pencerede yoğun 401/403 alırsa = saldırı
CRED_STUFF_MIN_IPS   = int(os.getenv("CRED_STUFF_MIN_IPS",   "10"))
CRED_STUFF_WINDOW_MIN = int(os.getenv("CRED_STUFF_WINDOW_MIN", "5"))

# İzlenecek login/auth endpoint desenleri (regex)
_LOGIN_PATHS_RAW = os.getenv(
    "LOGIN_PATHS",
    "/login,/signin,/auth,/wp-login,/admin/login,/account/login,/api/login,/api/auth"
)
LOGIN_PATHS: list[str] = [p.strip() for p in _LOGIN_PATHS_RAW.split(",") if p.strip()]

# ── Alert Suppression ─────────────────────────────────────────
# Aynı (source_ip, rule_id) cifti bu sure icinde tekrar gelirse bastir.
# 0 = suppression devre disi (batch rapor modunda kullanisli).
ALERT_SUPPRESS_MIN = int(os.getenv("ALERT_SUPPRESS_MIN", "10"))

# ── IP Whitelist ──────────────────────────────────────────────
# Virgülle ayrilmis IP ve CIDR listesi -- bu adresler hic alert uretmez.
# Ornek: "127.0.0.1,10.0.0.0/8,192.168.1.0/24"
TRUSTED_IPS_RAW = os.getenv("TRUSTED_IPS", "127.0.0.1,::1")

# ── Ollama Ayarları ───────────────────────────────────────────
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL    = os.getenv("OLLAMA_MODEL", "llama3")
OLLAMA_ENABLED  = os.getenv("OLLAMA_ENABLED", "false").lower() == "true"

# ── Dashboard ─────────────────────────────────────────────────
DASHBOARD_TITLE      = "🛡️ AI Cyber Sentinel"
DASHBOARD_REFRESH_SEC = 10   # Otomatik yenileme süresi

# ── Config Doğrulama ──────────────────────────────────────────
# Tüm ortam değişkenlerini başlangıçta kontrol et.
# Geçersiz bir değer varsa uyarı bas, sistemi çökertme.

def _validate_config() -> list[str]:
    """
    Config değerlerini tip ve aralık açısından doğrular.
    Hata bulunsa uyarı loglar; sistemi çökertmez (graceful degradation).

    Returns:
        Bulunan hataların listesi (boş ise her şey yolunda)
    """
    import logging
    _log = logging.getLogger(__name__)
    errors: list[str] = []

    def _check(name: str, value, min_val=None, max_val=None, kind=int):
        try:
            v = kind(value)
            if min_val is not None and v < min_val:
                errors.append(f"{name}={value!r} geçersiz — minimum {min_val}")
            if max_val is not None and v > max_val:
                errors.append(f"{name}={value!r} geçersiz — maksimum {max_val}")
        except (TypeError, ValueError):
            errors.append(f"{name}={value!r} tip hatası — beklenen: {kind.__name__}")

    _check("BRUTE_FORCE_THRESHOLD", BRUTE_FORCE_THRESHOLD, min_val=1, max_val=10_000)
    _check("BRUTE_FORCE_WINDOW_MIN", BRUTE_FORCE_WINDOW_MIN, min_val=1, max_val=1440)
    _check("SCAN_THRESHOLD",         SCAN_THRESHOLD,         min_val=1, max_val=100_000)
    _check("ALERT_SUPPRESS_MIN",     ALERT_SUPPRESS_MIN,     min_val=0, max_val=1440)
    _check("DASHBOARD_REFRESH_SEC",  DASHBOARD_REFRESH_SEC,  min_val=1, max_val=3600)

    if not LOG_FILE.parent.exists() and not DATA_DIR.exists():
        errors.append(f"DATA_DIR bulunamadı: {DATA_DIR}")

    if not PATTERNS_FILE.exists():
        errors.append(f"attack_patterns.json bulunamadı: {PATTERNS_FILE}")

    if OLLAMA_ENABLED:
        if not OLLAMA_BASE_URL.startswith(("http://", "https://")):
            errors.append(f"OLLAMA_BASE_URL geçersiz URL: {OLLAMA_BASE_URL!r}")
        if not OLLAMA_MODEL:
            errors.append("OLLAMA_MODEL boş olamaz")

    for err in errors:
        _log.warning(f"[CONFIG] {err}")

    return errors


# Modül yüklenince bir kez çalıştır — critical sorunları erken yakala
CONFIG_ERRORS: list[str] = _validate_config()
