# 🛡️ AI Cyber Sentinel

> Nginx/Apache log kayıtlarını gerçek zamanlı analiz eden, bilinen ve bilinmeyen
> saldırıları tespit eden, e-posta/Telegram bildirimi gönderen ve sonuçları
> görsel bir dashboard'da sunan yapay zeka destekli güvenlik sistemi.

**Geliştirici:** Sakarya Üniversitesi — Yönetim Bilişim Sistemleri  
**Stack:** Python · Pandas · Scikit-learn · Ollama · Streamlit

---

## 📸 Özellikler

| Özellik | Açıklama |
|---|---|
| 🔍 Log Ayrıştırma | Nginx/Apache Combined Format — Regex tabanlı |
| 🚨 Kural Motoru | SQL Injection, XSS, Path Traversal, LFI, Brute Force, CMD Injection |
| 🧠 ML Motoru | Isolation Forest ile bilinmeyen anomali tespiti |
| 🤖 LLM Analizi | Ollama entegrasyonu — kritik olayları Türkçe açıklatır |
| 📡 Canlı İzleme | `tail -f` benzeri gerçek zamanlı log izleme |
| 📧 E-posta Bildirimi | Gmail SMTP üzerinden otomatik uyarı |
| 📱 Telegram Bildirimi | Bot API üzerinden anlık mesaj |
| 📊 Dashboard | Streamlit — grafik, tablo, filtre, CSV indirme |

---

## 🚀 Kurulum

### 1. Repoyu klonla

```bash
git clone https://github.com/kullanici/ai-cyber-sentinel.git
cd ai-cyber-sentinel
```

### 2. Sanal ortam oluştur (önerilen)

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

> ⚠️ Tüm bildirim kanalları **isteğe bağlıdır**. Hiçbirini doldurmasan da sistem çalışır.

### 5. Dashboard'u başlat

```bash
streamlit run dashboard/app.py
```

Tarayıcıda `http://localhost:8501` adresini aç.

---

## 📁 Proje Yapısı

```
ai-cyber-sentinel/
│
├── core/                        # İş mantığı katmanı
│   ├── __init__.py
│   ├── log_parser.py            # Ham log → Pandas DataFrame
│   ├── detection_engine.py      # Kural tabanlı + Brute Force tespiti
│   ├── ml_engine.py             # Isolation Forest anomali tespiti
│   ├── ai_analyzer.py           # Ollama LLM entegrasyonu
│   ├── notifier.py              # E-posta + Telegram bildirimi
│   └── watcher.py               # Gerçek zamanlı log izleme
│
├── dashboard/
│   ├── __init__.py
│   └── app.py                   # Streamlit arayüzü
│
├── data/
│   ├── sample_access.log        # Test verisi
│   └── attack_patterns.json     # Kural seti (Python bilmeden düzenlenebilir)
│
├── tests/
│   └── test_detection.py        # 44 birim testi
│
├── config.py                    # Merkezi yapılandırma
├── requirements.txt
├── .env.example
└── README.md
```

---

## 🔍 Tespit Edilen Saldırı Türleri

| Kural ID | Saldırı Türü | Şiddet |
|---|---|---|
| `SQLI_001` | SQL Injection | 🔴 Kritik |
| `CMD_001` | Command Injection | 🔴 Kritik |
| `LFI_001` | Local File Inclusion | 🔴 Kritik |
| `PATH_001` | Path Traversal | 🟠 Yüksek |
| `XSS_001` | Cross-Site Scripting | 🟠 Yüksek |
| `BF_001` | Brute Force (davranışsal) | 🟠 Yüksek |
| `SCAN_001` | Otomatik Tarayıcı | 🟡 Orta |
| `ML_001` | ML Anomali (bilinmeyen) | 🟡 Orta–Yüksek |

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

Gmail hesabınla e-posta bildirimi göndermek için normal şifre değil,
**Uygulama Şifresi** gerekir:

1. [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords) adresine git
2. "Uygulama seç" → "Diğer" → "AI Cyber Sentinel"
3. Oluşturulan 16 haneli şifreyi `.env` dosyasına `SMTP_PASS` olarak yaz

---

## 📱 Telegram Bot Kurulumu

1. Telegram'da `@BotFather`'a yaz → `/newbot`
2. Bot adını gir → Token'ı kopyala → `.env` dosyasına yaz
3. Botu gruba ekle veya kendinle konuşmaya başla
4. Chat ID almak için tarayıcıda aç:
   ```
   https://api.telegram.org/bot<TOKEN>/getUpdates
   ```

---

## 🧪 Testleri Çalıştır

```bash
# pytest ile (kuruluysa)
pip install pytest
python -m pytest tests/ -v

# pytest olmadan
python tests/test_detection.py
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
# config.py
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

# Parse
df = LogParser("access.log").parse()

# Kural tespiti
alerts = DetectionEngine().analyze(df)

# ML anomali tespiti
anomalies = MLAnomalyDetector().detect(df)

print(f"{len(alerts)} kural uyarısı, {len(anomalies)} ML anomalisi")
```

---

## 📄 Lisans

MIT License — Akademik ve kişisel kullanım serbesttir.