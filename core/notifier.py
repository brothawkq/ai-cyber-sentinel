"""
core/notifier.py — Uyarı Bildirimi Modülü
══════════════════════════════════════════
Sorumluluk:
    Kritik güvenlik olaylarını e-posta ve/veya
    Telegram üzerinden bildirir.

Tasarım — Strateji Deseni (Strategy Pattern):
    Her kanal (E-posta, Telegram) ayrı bir sınıf.
    NotificationManager ikisini de yönetir.
    Yeni kanal eklemek için sadece yeni sınıf yaz,
    mevcut kodu değiştirmene gerek yok.

.env Ayarları:
    # E-posta
    SMTP_HOST=smtp.gmail.com
    SMTP_PORT=587
    SMTP_USER=senin@gmail.com
    SMTP_PASS=uygulama-sifresi         # Gmail App Password
    ALERT_EMAIL=bildirim@ornek.com

    # Telegram
    TELEGRAM_BOT_TOKEN=123456:ABC...   # @BotFather'dan al
    TELEGRAM_CHAT_ID=-100123456789     # Grup veya kullanıcı ID
"""

import os
import logging
import smtplib
from abc import ABC, abstractmethod
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from html import escape      # DÜZELTME (BUG #5): HTML injection koruması
from pathlib import Path
from datetime import datetime

import pandas as pd

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from dotenv import load_dotenv
load_dotenv()

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────
# Bildirim Mesajı Yapısı
# ─────────────────────────────────────────────────────────────

class AlertMessage:
    """
    Kanaldan bağımsız bildirim mesajı.
    Her kanal bunu kendi formatına çevirir.
    """

    def __init__(self, events_df: pd.DataFrame):
        self.events_df   = events_df
        self.event_count = len(events_df)
        self.critical    = int((events_df["severity"] == "critical").sum())
        self.high        = int((events_df["severity"] == "high").sum())
        self.unique_ips  = events_df["source_ip"].nunique()
        self.timestamp   = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    def to_plain_text(self) -> str:
        """Düz metin formatı — e-posta ve Telegram için temel."""
        lines = [
            f"🛡️ AI CYBER SENTINEL — GÜVENLİK UYARISI",
            f"{'─' * 45}",
            f"⏰ Zaman    : {self.timestamp}",
            f"🚨 Toplam  : {self.event_count} olay",
            f"🔴 Kritik  : {self.critical}",
            f"🟠 Yüksek  : {self.high}",
            f"🌐 Kaynak IP: {self.unique_ips} farklı adres",
            f"{'─' * 45}",
            f"İLK 5 OLAY:",
        ]
        for _, row in self.events_df.head(5).iterrows():
            lines.append(
                f"  [{row['severity'].upper():8}] "
                f"{row['attack_type']} — "
                f"{row['source_ip']}"
            )
        lines.append(f"{'─' * 45}")
        lines.append("Detaylar için dashboard'u kontrol et.")
        return "\n".join(lines)

    def to_html(self) -> str:
        """HTML formatı — e-posta için zengin içerik."""
        severity_colors = {
            "critical": "#ff3a5c",
            "high":     "#ffaa00",
            "medium":   "#0099ff",
            "low":      "#00cc66",
        }

        rows_html = ""
        for _, row in self.events_df.head(10).iterrows():
            color = severity_colors.get(row["severity"], "#888")
            # DÜZELTME (BUG #5): Saldırgan kontrolündeki alanlar HTML-escape ediliyor.
            safe_severity = escape(str(row.get("severity",   "")))
            safe_attack   = escape(str(row.get("attack_type","unknown")))
            safe_ip       = escape(str(row.get("source_ip",  "")))
            safe_evidence = escape(str(row.get("evidence",   ""))[:60])
            rows_html += f"""
            <tr>
              <td style="padding:6px 10px;color:{color};font-weight:bold;">
                {safe_severity.upper()}
              </td>
              <td style="padding:6px 10px;">{safe_attack}</td>
              <td style="padding:6px 10px;font-family:monospace;">{safe_ip}</td>
              <td style="padding:6px 10px;font-size:11px;color:#666;">
                {safe_evidence}
              </td>
            </tr>"""

        return f"""
        <html><body style="font-family:monospace;background:#080b10;color:#c9d8e4;padding:20px;">
          <h2 style="color:#ff3a5c;">🛡️ AI Cyber Sentinel — Güvenlik Uyarısı</h2>
          <p style="color:#4a6478;">{self.timestamp}</p>
          <table style="border-collapse:collapse;width:100%;margin:16px 0;">
            <tr style="background:#0d1520;">
              <td style="padding:8px 16px;color:#0099ff;font-size:24px;font-weight:bold;">
                {self.event_count}
              </td>
              <td style="padding:8px 16px;color:#4a6478;">toplam olay</td>
              <td style="padding:8px 16px;color:#ff3a5c;font-size:24px;font-weight:bold;">
                {self.critical}
              </td>
              <td style="padding:8px 16px;color:#4a6478;">kritik</td>
            </tr>
          </table>
          <table style="border-collapse:collapse;width:100%;border:1px solid #1e2d3d;">
            <thead>
              <tr style="background:#0d1520;color:#4a6478;font-size:11px;">
                <th style="padding:8px 10px;text-align:left;">ŞİDDET</th>
                <th style="padding:8px 10px;text-align:left;">SALDIRI TÜRÜ</th>
                <th style="padding:8px 10px;text-align:left;">KAYNAK IP</th>
                <th style="padding:8px 10px;text-align:left;">KANIT</th>
              </tr>
            </thead>
            <tbody>{rows_html}</tbody>
          </table>
        </body></html>"""


# ─────────────────────────────────────────────────────────────
# Kanal Soyut Sınıfı (Strategy)
# ─────────────────────────────────────────────────────────────

class NotificationChannel(ABC):
    """
    Tüm bildirim kanallarının uyması gereken arayüz.
    Yeni kanal (Slack, Discord vb.) eklemek için bu sınıfı genişlet.
    """

    @abstractmethod
    def send(self, message: AlertMessage) -> bool:
        """
        Bildirimi gönder.
        Returns: True başarılıysa, False hata varsa.
        """
        ...

    @abstractmethod
    def is_configured(self) -> bool:
        """Gerekli .env değişkenleri ayarlanmış mı?"""
        ...


# ─────────────────────────────────────────────────────────────
# E-posta Kanalı
# ─────────────────────────────────────────────────────────────

class EmailChannel(NotificationChannel):
    """Gmail SMTP üzerinden e-posta bildirimi."""

    def __init__(self):
        self.host      = os.getenv("SMTP_HOST", "smtp.gmail.com")
        self.port      = int(os.getenv("SMTP_PORT", "587"))
        self.user      = os.getenv("SMTP_USER", "")
        self.password  = os.getenv("SMTP_PASS", "")
        self.recipient = os.getenv("ALERT_EMAIL", "")

    def is_configured(self) -> bool:
        return all([self.user, self.password, self.recipient])

    def send(self, message: AlertMessage) -> bool:
        if not self.is_configured():
            logger.warning("E-posta kanalı yapılandırılmamış (.env eksik)")
            return False

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = (
                f"🚨 [{message.critical} Kritik] AI Cyber Sentinel Uyarısı — "
                f"{message.timestamp}"
            )
            msg["From"]    = self.user
            msg["To"]      = self.recipient

            # Hem düz metin hem HTML ekle — e-posta istemcisi hangisini
            # göstereceğine karar verir (HTML desteklenmiyorsa düz metin)
            msg.attach(MIMEText(message.to_plain_text(), "plain", "utf-8"))
            msg.attach(MIMEText(message.to_html(),       "html",  "utf-8"))

            with smtplib.SMTP(self.host, self.port) as server:
                server.ehlo()
                server.starttls()     # TLS şifrelemesi
                server.login(self.user, self.password)
                server.sendmail(self.user, self.recipient, msg.as_string())

            logger.info(f"E-posta gönderildi → {self.recipient}")
            return True

        except smtplib.SMTPAuthenticationError:
            logger.error("E-posta kimlik doğrulama hatası. Gmail App Password kullanıyor musun?")
            return False
        except Exception as e:
            logger.error(f"E-posta gönderilemedi: {e}")
            return False


# ─────────────────────────────────────────────────────────────
# Telegram Kanalı
# ─────────────────────────────────────────────────────────────

class TelegramChannel(NotificationChannel):
    """
    Telegram Bot API üzerinden mesaj bildirimi.

    Bot oluşturma adımları:
        1. Telegram'da @BotFather'a yaz
        2. /newbot → bot adı ver → token al
        3. Botu gruba ekle veya kendin mesaj at
        4. Chat ID almak için: https://api.telegram.org/bot<TOKEN>/getUpdates
    """

    _API_BASE = "https://api.telegram.org/bot{token}/sendMessage"

    def __init__(self):
        self.token   = os.getenv("TELEGRAM_BOT_TOKEN", "")
        self.chat_id = os.getenv("TELEGRAM_CHAT_ID", "")

    def is_configured(self) -> bool:
        return bool(self.token and self.chat_id)

    def send(self, message: AlertMessage) -> bool:
        if not self.is_configured():
            logger.warning("Telegram kanalı yapılandırılmamış (.env eksik)")
            return False

        try:
            import requests as req_lib
        except ImportError:
            logger.error("requests kütüphanesi yüklü değil: pip install requests")
            return False

        # Telegram MarkdownV2 formatı
        text = self._build_telegram_message(message)

        try:
            response = req_lib.post(
                self._API_BASE.format(token=self.token),
                json={
                    "chat_id":    self.chat_id,
                    "text":       text,
                    "parse_mode": "HTML",  # HTML daha güvenli (MarkdownV2 çok hassas)
                },
                timeout=10,
            )
            response.raise_for_status()
            logger.info(f"Telegram mesajı gönderildi → chat_id: {self.chat_id}")
            return True

        except Exception as e:
            logger.error(f"Telegram mesajı gönderilemedi: {e}")
            return False

    def _build_telegram_message(self, message: AlertMessage) -> str:
        """Telegram için HTML formatında mesaj oluşturur."""
        lines = [
            f"<b>🛡️ AI Cyber Sentinel — Güvenlik Uyarısı</b>",
            f"<code>{message.timestamp}</code>",
            f"",
            f"🚨 <b>{message.event_count}</b> olay tespit edildi",
            f"🔴 Kritik: <b>{message.critical}</b>",
            f"🟠 Yüksek: <b>{message.high}</b>",
            f"🌐 Kaynak IP: <b>{message.unique_ips}</b> farklı adres",
            f"",
            f"<b>İlk 5 olay:</b>",
        ]
        for _, row in message.events_df.head(5).iterrows():
            emoji = "🔴" if row["severity"] == "critical" else "🟠"
            lines.append(
                f"{emoji} <code>{row['source_ip']:15}</code> "
                f"— {row['attack_type']}"
            )
        return "\n".join(lines)


# ─────────────────────────────────────────────────────────────
# Bildirim Yöneticisi
# ─────────────────────────────────────────────────────────────

class NotificationManager:
    """
    Tüm kanalları yönetir. Eşik aşıldığında otomatik bildirim gönderir.

    Kullanım:
        manager = NotificationManager()
        manager.notify_if_critical(alerts_df)
    """

    # Kaç kritik olay olursa bildirim gönderilsin?
    CRITICAL_THRESHOLD = int(os.getenv("NOTIFY_CRITICAL_THRESHOLD", "1"))

    def __init__(self):
        self._channels: list[NotificationChannel] = [
            EmailChannel(),
            TelegramChannel(),
        ]
        # Yapılandırılmış kanalları logla
        for ch in self._channels:
            status = "✅ yapılandırıldı" if ch.is_configured() else "⚠️ yapılandırılmamış"
            logger.info(f"  {ch.__class__.__name__}: {status}")

    def notify_if_critical(self, alerts_df: pd.DataFrame) -> int:
        """
        Kritik olay sayısı eşiği aşarsa tüm kanallara bildirim gönderir.

        Args:
            alerts_df: DetectionEngine'den gelen uyarılar DataFrame'i

        Returns:
            Başarıyla gönderilen bildirim sayısı
        """
        if alerts_df.empty:
            return 0

        critical_count = int((alerts_df["severity"] == "critical").sum())

        if critical_count < self.CRITICAL_THRESHOLD:
            logger.debug(
                f"Kritik olay sayısı ({critical_count}) eşiğin ({self.CRITICAL_THRESHOLD}) "
                f"altında — bildirim gönderilmedi."
            )
            return 0

        message = AlertMessage(alerts_df)
        sent    = 0

        for channel in self._channels:
            if channel.is_configured():
                success = channel.send(message)
                if success:
                    sent += 1

        logger.info(f"Bildirim gönderildi: {sent}/{len(self._channels)} kanal başarılı.")
        return sent

    def send_test(self) -> dict[str, bool]:
        """
        Tüm kanallara test mesajı gönderir.
        Yapılandırmayı doğrulamak için kullanılır.
        """
        import numpy as np

        # Sahte bir uyarı DataFrame'i oluştur
        test_df = pd.DataFrame([{
            "timestamp":   pd.Timestamp.now(),
            "source_ip":   "1.2.3.4",
            "attack_type": "Test Bildirimi",
            "severity":    "critical",
            "rule_id":     "TEST_001",
            "description": "Bu bir test bildirimidir.",
            "evidence":    "TEST — gerçek bir saldırı değil",
        }])
        message = AlertMessage(test_df)
        results = {}

        for channel in self._channels:
            name = channel.__class__.__name__
            if channel.is_configured():
                results[name] = channel.send(message)
            else:
                results[name] = False
                logger.info(f"{name} yapılandırılmamış, atlandı.")

        return results


# ─────────────────────────────────────────────────────────────
# Hızlı Test: python core/notifier.py
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s | %(name)s | %(message)s"
    )

    manager = NotificationManager()

    print("\n📋 Kanal Durumu:")
    for ch in manager._channels:
        status = "✅ Hazır" if ch.is_configured() else "⚠️  Yapılandırılmamış"
        print(f"   {ch.__class__.__name__:20} → {status}")

    print("\nℹ️  Kanalları etkinleştirmek için .env dosyasını doldur:")
    print("   E-posta : SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, ALERT_EMAIL")
    print("   Telegram: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID")
    print("\n   Ardından: python core/notifier.py → test mesajı gönderilir.")

    # Eğer en az bir kanal yapılandırılmışsa test gönder
    configured = [ch for ch in manager._channels if ch.is_configured()]
    if configured:
        print(f"\n{len(configured)} kanal yapılandırılmış, test gönderiliyor...")
        results = manager.send_test()
        for ch_name, success in results.items():
            icon = "✅" if success else "❌"
            print(f"   {icon} {ch_name}")