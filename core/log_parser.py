"""
core/log_parser.py — Log Ayrıştırma Modülü
════════════════════════════════════════════
Sorumluluk (Single Responsibility):
    Ham .log dosyasını okur, her satırı regex ile ayrıştırır
    ve temiz, tiplendirilmiş bir Pandas DataFrame döndürür.

Bu modül HİÇBİR tespit veya analiz yapmaz.
Sadece "ham metin → yapılandırılmış veri" dönüşümünü yapar.
"""

import re
import logging
from pathlib import Path

import pandas as pd

# config.py'den merkezi ayarları al
import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from config import LOG_PATTERN

# ── Modül düzeyinde logger ────────────────────────────────────
# print() kullanmak yerine logging tercih ediyoruz.
# Böylece log seviyesini (DEBUG/INFO/WARNING) dışarıdan kontrol edebiliriz.
logger = logging.getLogger(__name__)


class LogParser:
    """
    Nginx / Apache Combined Log Format dosyalarını ayrıştırır.

    Kullanım:
        parser = LogParser("data/sample_access.log")
        df     = parser.parse()
    """

    # Nginx Combined Log Format'taki zaman damgası formatı
    # Örnek: 05/Mar/2026:08:01:12 +0300
    _DATETIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

    def __init__(self, log_path: str | Path):
        """
        Args:
            log_path: Okunacak .log dosyasının yolu (str veya Path kabul edilir).
        """
        self.log_path = Path(log_path)
        self._pattern = re.compile(LOG_PATTERN)  # Regex'i bir kez derle, performans++
        self._stats: dict = {}                   # parse() her çağrıldığında sıfırlanır

    # ── Ana Metot ─────────────────────────────────────────────

    def parse(self) -> pd.DataFrame:
        """
        Log dosyasını satır satır okur ve DataFrame döndürür.

        Returns:
            pd.DataFrame: Sütunlar — ip, ident, user, timestamp, method,
                          path, status, size, referer, user_agent

        Raises:
            FileNotFoundError: Log dosyası bulunamazsa.
        """
        # ── DÜZELTİLDİ: Her parse() çağrısında sayaçları sıfırla.
        # Önceki versiyonda __init__ içindeydi; aynı parser nesnesi
        # iki kez çağrılınca sayılar katlanıyordu.
        self._stats = {"total": 0, "parsed": 0, "skipped": 0}

        if not self.log_path.exists():
            raise FileNotFoundError(
                f"Log dosyası bulunamadı: {self.log_path}\n"
                f"Çalışma dizini: {Path.cwd()}"
            )

        logger.info(f"Log dosyası okunuyor: {self.log_path}")

        rows = []  # Her satırın ayrıştırılmış dict'ini burada biriktiriyoruz

        with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
            for line_number, raw_line in enumerate(f, start=1):
                self._stats["total"] += 1
                line = raw_line.strip()

                if not line:  # Boş satırı sessizce geç
                    self._stats["skipped"] += 1
                    continue

                parsed_row = self._parse_line(line, line_number)

                if parsed_row:
                    rows.append(parsed_row)
                    self._stats["parsed"] += 1
                else:
                    self._stats["skipped"] += 1
                    logger.debug(f"Satır {line_number} ayrıştırılamadı: {line[:60]}...")

        logger.info(
            f"Ayrıştırma tamamlandı — "
            f"Toplam: {self._stats['total']} | "
            f"Başarılı: {self._stats['parsed']} | "
            f"Atlandı: {self._stats['skipped']}"
        )

        if not rows:
            logger.warning("Hiçbir satır ayrıştırılamadı. Boş DataFrame döndürülüyor.")
            return pd.DataFrame()

        df = pd.DataFrame(rows)
        df = self._cast_types(df)    # Veri tiplerini düzelt
        df = self._add_features(df)  # Analiz için türetilmiş sütunlar ekle

        return df

    # ── Yardımcı (Private) Metotlar ───────────────────────────

    def _parse_line(self, line: str, line_number: int) -> dict | None:
        """
        Tek bir log satırını regex ile eşleştirir.

        Args:
            line:        Ham log satırı metni.
            line_number: Hata mesajı için satır numarası.

        Returns:
            Başarılıysa alan:değer dict'i, eşleşme yoksa None.
        """
        match = self._pattern.match(line)

        if not match:
            return None

        data = match.groupdict()

        # Eksik opsiyonel alanları güvenli varsayılan değerle doldur
        data["referer"]    = data.get("referer") or "-"
        data["user_agent"] = data.get("ua")      or "-"
        data.pop("ua", None)  # 'ua' yerine 'user_agent' adını kullanıyoruz

        return data

    def _cast_types(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        String olarak gelen sütunları doğru veri tiplerine çevirir.

        Neden önemli:
            - status sütunu int olmazsa  df[df.status == 401] çalışmaz.
            - timestamp datetime olmazsa zaman serisi analizi yapılamaz.
        """
        # HTTP durum kodu → integer
        df["status"] = pd.to_numeric(df["status"], errors="coerce").astype("Int64")

        # Yanıt boyutu → integer ("-" değerlerini 0 yap)
        df["size"] = (
            df["size"]
            .replace("-", "0")
            .pipe(pd.to_numeric, errors="coerce")
            .fillna(0)
            .astype("Int64")
        )

        # Zaman damgası → timezone-aware datetime
        df["timestamp"] = pd.to_datetime(
            df["time"],
            format=self._DATETIME_FORMAT,
            errors="coerce",  # Ayrıştırılamazsa NaT yap, crash etme
            utc=True          # UTC'ye normalize et (karşılaştırma için)
        )

        return df

    def _add_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Tespit motorunun ihtiyaç duyacağı türetilmiş sütunları ekler.

        Türetilmiş sütunlar (ham log'da olmayan):
            - hour         : İsteğin yapıldığı saat (0-23)
            - is_error     : HTTP 4xx veya 5xx mı?
            - is_auth_fail : HTTP 401 mi? (Brute Force tespiti için)
            - full_request : path + user_agent birleşimi (SQLi/XSS taraması için)
        """
        df["hour"]         = df["timestamp"].dt.hour
        df["is_error"]     = df["status"].between(400, 599, inclusive="both")
        df["is_auth_fail"] = df["status"] == 401

        # URL'deki tüm şüpheli karakterler path içinde zaten var,
        # ancak bazı payload'lar User-Agent'a gizlenebilir.
        # Tespit motoruna her ikisini birden verebilmek için birleştiriyoruz.
        df["full_request"] = (
            df["path"].fillna("") + " " + df["user_agent"].fillna("")
        )

        # Sütunları anlamlı bir sıraya koy
        ordered_cols = [
            "timestamp", "ip", "method", "path", "status",
            "size", "user_agent", "referer",
            "hour", "is_error", "is_auth_fail", "full_request",
            # Ham alanları sona bırakıyoruz (gerekirse hata ayıklama için)
            "time", "ident", "user"
        ]
        # Sadece mevcut sütunları seç (opsiyonel alanlar eksik olabilir)
        df = df[[c for c in ordered_cols if c in df.columns]]

        return df

    # ── İstatistik & Debug ────────────────────────────────────

    @property
    def stats(self) -> dict:
        """Son parse() çağrısının istatistiklerini döndürür."""
        return self._stats.copy()

    def summary(self, df: pd.DataFrame) -> None:
        """
        DataFrame hakkında okunabilir bir özet yazdırır.
        Geliştirme sırasında hızlı kontrol için kullanışlıdır.
        """
        if df.empty:
            print("DataFrame boş.")
            return

        print("=" * 55)
        print(f"  📄 TOPLAM KAYIT        : {len(df)}")
        print(f"  ✅ BAŞARILI (2xx)       : {(df['status'].between(200, 299)).sum()}")
        print(f"  ⚠️  HATA (4xx/5xx)      : {df['is_error'].sum()}")
        print(f"  🔐 AUTH HATA (401)      : {df['is_auth_fail'].sum()}")
        print(f"  🌐 BENZERSİZ IP         : {df['ip'].nunique()}")
        print(f"  📅 İLK İSTEK           : {df['timestamp'].min()}")
        print(f"  📅 SON İSTEK           : {df['timestamp'].max()}")
        print("=" * 55)


# ── Hızlı Test: python core/log_parser.py ────────────────────
if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s | %(name)s | %(message)s"
    )

    from config import LOG_FILE

    parser = LogParser(LOG_FILE)
    df     = parser.parse()

    parser.summary(df)

    print("\n📋 İlk 5 satır:")
    print(df[["timestamp", "ip", "method", "path", "status"]].head())

    print("\n🔎 Veri tipleri:")
    print(df.dtypes)

    # ── Stats sıfırlama testi
    df2 = parser.parse()
    assert parser.stats["total"] == 48, "HATA: stats katlandı!"
    print("\n✅ Stats sıfırlama testi geçti.")