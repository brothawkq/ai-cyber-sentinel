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