<div align="center">

# 🛡️ AI Cyber Sentinel

**Nginx/Apache log kayıtlarını ve ağ trafiğini gerçek zamanlı analiz eden,  
bilinen ve bilinmeyen saldırıları tespit eden yapay zeka destekli güvenlik sistemi.**

![Python](https://img.shields.io/badge/Python-3.x-blue?style=flat-square&logo=python)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?style=flat-square&logo=streamlit)
![Scikit-learn](https://img.shields.io/badge/ML-Scikit--learn-F7931E?style=flat-square&logo=scikit-learn)
![SQLite](https://img.shields.io/badge/DB-SQLite-003B57?style=flat-square&logo=sqlite)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=flat-square)

**Geliştirici:** Sakarya Üniversitesi — Yönetim Bilişim Sistemleri

</div>

---

## 🏗️ Mimari: İki Katmanlı Tespit

Sistem, ortamı **otomatik olarak algılar** ve doğru katmanı etkinleştirir:

```
┌──────────────────────────────────────────────────┐
│            SYSTEM MONITOR (Orkestratör)          │
│   Log dosyası VAR?  → Katman 2 aktif             │
│   Log dosyası YOK?  → Katman 1 aktif             │
│   İkisi de varsa    → Paralel çalışır            │
└────────────────┬─────────────────────────────────┘
                 │
     ┌───────────┴───────────┐
     ▼                       ▼
┌──────────┐         ┌──────────────────┐
│ KATMAN 1 │         │    KATMAN 2      │
│  Ağ İzle │         │   Log Analizi    │
│ psutil   │         │ Nginx / Apache   │
│ NetworkML│         │ DetectionEngine  │
└──────────┘         └──────────────────┘
     │                       │
     └───────────┬───────────┘
                 ▼
     ┌─────────────────────┐
     │    DATABASE (SQLite) │
     │    alerts tablosu   │
     │    daily_stats      │
     └─────────────────────┘
```

---

## ✨ Özellikler

### 🔒 Tespit Motorları

| Özellik | Açıklama |
|---------|----------|
| 🔍 **Log Ayrıştırma** | Nginx/Apache Combined Format — Regex tabanlı |
| 🚨 **Kural Motoru** | SQL Injection, XSS, Path Traversal, LFI, Brute Force, CMD Injection |
| 🧠 **Log ML** | Isolation Forest ile HTTP log anomali tespiti |
| 🌐 **Ağ İzleyici** | Aktif bağlantılar, dinleyen portlar, şüpheli process isimleri |
| 🔬 **Ağ ML** | Ağ bağlantı metriklerinde (port sayısı, dış IP, trafik hızı) anomali tespiti |
| 🤖 **LLM Analizi** | Ollama entegrasyonu — kritik olayları Türkçe açıklar |
| 📡 **Canlı İzleme** | `tail -f` benzeri gerçek zamanlı log izleme |

### 🕵️ Tehdit İstihbaratı (Çoklu Sağlayıcı)

Tespit edilen IP'ler otomatik olarak sorgulanır. Sağlayıcılar sırayla denenir:

| Öncelik | Sağlayıcı | API Key | Kota |
|---------|-----------|---------|------|
| 1 | **AbuseIPDB** | Gerekli (ücretsiz) | 1.000/gün — abuse skoru, TOR tespiti |
| 2 | **ip-api.com** | Gerekmiyor | 45/dakika — ülke, şehir, ISP |
| 3 | **ipwho.is** | Gerekmiyor | 10.000/ay — yedek sağlayıcı |

> Tüm sağlayıcılar başarısız olsa da sistem çalışmaya devam eder. Aynı IP 24 saat önbelleklenir.

### 📊 Raporlama ve Dashboard

| Özellik | Açıklama |
|---------|----------|
| 📄 **PDF Rapor** | Grafik + tablo + özet — reportlab ile profesyonel format |
| 📊 **Excel Rapor** | 3 sekme: Özet / Uyarılar / İstatistik — openpyxl |
| 🖥️ **Dashboard** | Streamlit — grafik, tablo, filtre, CSV indirme |
| 🔐 **Dashboard Auth** | PBKDF2-SHA256, 5 hatalı girişte 60 sn kilit |
| 🗄️ **Kalıcı Depolama** | SQLite — sistem kapansa bile uyarı geçmişi korunur |

### 📣 Bildirimler

| Kanal | Açıklama |
|-------|----------|
| 📧 **E-posta** | Gmail SMTP üzerinden otomatik uyarı |
| 📱 **Telegram** | Bot API üzerinden anlık mesaj |

---

## 🔍 Tespit Edilen Saldırı Türleri

| Kural ID | Saldırı Türü | Şiddet |
|----------|--------------|--------|
| `SQLI_001` | SQL Injection | 🔴 Kritik |
| `CMD_001` | Command Injection | 🔴 Kritik |
| `LFI_001` | Local File Inclusion | 🔴 Kritik |
| `PATH_001` | Path Traversal | 🟠 Yüksek |
| `XSS_001` | Cross-Site Scripting | 🟠 Yüksek |
| `BF_001` | Brute Force (davranışsal) | 🟠 Yüksek |
| `SCAN_001` | Otomatik Tarayıcı / Port Tarama | 🟡 Orta |
| `NET_001` | Ağ Anomalisi (NetworkML) | 🟡 Orta–Yüksek |
| `ML_001` | Log ML Anomalisi (bilinmeyen) | 🟡 Orta–Yüksek |

---

## 🚀 Kurulum

### 1. Repoyu klonla

```bash
git clone https://github.com/brothawkq/AiCyber-sentinel_Demo.git
cd AiCyber-sentinel_Demo
```

### 2. Sanal ortam oluştur

```bash
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows
.venv\Scripts\activate
```

### 3. Bağımlılıkları yükle

```bash
pip install -r requirements.txt
```

### 4. Ortam değişkenlerini ayarla

```bash
cp .env.example .env
```

`.env` dosyasını aç ve doldurmak istediğin kanalları yapılandır:

```env
# Dashboard şifresi (isteğe bağlı — boşsa auth devre dışı)
DASHBOARD_PASSWORD=güçlü_şifreniz

# Tehdit İstihbaratı (isteğe bağlı)
ABUSEIPDB_API_KEY=         # https://www.abuseipdb.com/register

# Ollama (isteğe bağlı)
OLLAMA_ENABLED=false
OLLAMA_MODEL=llama3

# E-posta (isteğe bağlı)
SMTP_USER=senin@gmail.com
SMTP_PASS=gmail-uygulama-sifresi
ALERT_EMAIL=bildirim@ornek.com

# Telegram (isteğe bağlı)
TELEGRAM_BOT_TOKEN=123456:ABC...
TELEGRAM_CHAT_ID=-100123456789
```

> ⚠️ Tüm kanallar **isteğe bağlıdır**. Hiçbirini doldurmasan da sistem çalışır.

### 5. Dashboard'u başlat

```bash
streamlit run dashboard/app.py
```

Tarayıcıda `http://localhost:8501` adresini aç.

---

## 📁 Proje Yapısı

```
AiCyber-sentinel_Demo/
│
├── core/                          # İş mantığı katmanı
│   ├── system_monitor.py          # Orkestratör — katman seçimi otomatik
│   ├── log_parser.py              # Ham log → Pandas DataFrame
│   ├── detection_engine.py        # Kural tabanlı + Brute Force tespiti
│   ├── ml_engine.py               # Isolation Forest — HTTP log anomalisi
│   ├── network_monitor.py         # Katman 1: Ağ bağlantı izleyici (psutil)
│   ├── network_ml.py              # Katman 1 ML: Ağ trafik anomali tespiti
│   ├── threat_intel.py            # Tehdit istihbaratı (AbuseIPDB + ip-api + ipwho)
│   ├── database.py                # SQLite kalıcı depolama (WAL modu)
│   ├── reporter.py                # PDF ve Excel rapor üreticisi
│   ├── ai_analyzer.py             # Ollama LLM entegrasyonu
│   ├── notifier.py                # E-posta + Telegram bildirimi
│   └── watcher.py                 # Gerçek zamanlı log izleme
│
├── dashboard/
│   ├── app.py                     # Streamlit arayüzü
│   └── auth.py                    # PBKDF2 şifre koruması + brute force kilidi
│
├── data/
│   ├── sample_access.log          # Test log verisi
│   ├── attack_patterns.json       # Kural seti (JSON — Python bilmeden düzenlenebilir)
│   ├── sentinel.db                # SQLite veritabanı (otomatik oluşur)
│   ├── log_anomaly_model.pkl      # Eğitilmiş Isolation Forest modeli
│   ├── log_anomaly_scaler.pkl     # Feature scaler
│   └── log_anomaly_model.features.pkl  # Feature listesi
│
├── tests/
│   └── test_detection.py          # 44 birim testi
│
├── config.py                      # Merkezi yapılandırma
├── requirements.txt
├── requirements-dev.txt           # Test/lint bağımlılıkları
├── .env.example
└── README.md
```

---

## 🤖 Ollama Kurulumu (isteğe bağlı)

```bash
# 1. Ollama'yı kur → https://ollama.com
# 2. Modeli indir
ollama pull llama3

# 3. .env dosyasını güncelle
OLLAMA_ENABLED=true
OLLAMA_MODEL=llama3
```

Desteklenen modeller: `llama3`, `mistral`, `phi3`, `gemma`

---

## 📧 Gmail Uygulama Şifresi

Gmail hesabınla e-posta bildirimi göndermek için normal şifre değil, **Uygulama Şifresi** gerekir:

1. [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords) adresine git
2. "Uygulama seç" → "Diğer" → "AI Cyber Sentinel"
3. Oluşturulan 16 haneli şifreyi `.env` dosyasına `SMTP_PASS` olarak yaz

---

## 📱 Telegram Bot Kurulumu

1. Telegram'da `@BotFather`'a yaz → `/newbot`
2. Bot adını gir → Token'ı kopyala → `.env` dosyasına yaz
3. Chat ID almak için tarayıcıda aç:
   ```
   https://api.telegram.org/bot<TOKEN>/getUpdates
   ```

---

## 🧪 Testleri Çalıştır

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

Beklenen çıktı:
```
✅ Geçen     : 44
❌ Başarısız : 0
📊 Toplam   : 44
```

---

## 🔧 Gerçek Log Dosyası Bağlama

`config.py` dosyasında `LOG_FILE` değişkenini değiştir:

```python
LOG_FILE = Path("/var/log/nginx/access.log")   # Nginx
LOG_FILE = Path("/var/log/apache2/access.log") # Apache
```

Veya dashboard sidebar'dan dosya yolunu değiştirebilirsin.

---

## 📖 Modülleri Bağımsız Kullanma

```python
from core.log_parser       import LogParser
from core.detection_engine import DetectionEngine
from core.ml_engine        import MLAnomalyDetector
from core.threat_intel     import ThreatIntel

# Parse
df = LogParser("access.log").parse()

# Kural tespiti
alerts = DetectionEngine().analyze(df)

# ML anomali tespiti
anomalies = MLAnomalyDetector().detect(df)

# IP tehdit sorgulama
intel = ThreatIntel()
info = intel.lookup("1.2.3.4")
print(f"Abuse Skoru: {info.abuse_score}, Ülke: {info.country}")

print(f"{len(alerts)} kural uyarısı, {len(anomalies)} ML anomalisi")
```

---

## 📄 Lisans

MIT License — Akademik ve kişisel kullanım serbesttir.
