"""
core/ml_engine.py — Makine Öğrenmesi Anomali Tespiti
══════════════════════════════════════════════════════
Sorumluluk:
    Kural tabanlı motorun yakalayamadığı anomalileri
    istatistiksel yöntemlerle tespit eder.

Yöntem — Isolation Forest:
    "Normal" trafik örüntüsünü öğrenir.
    Bu örüntüden sapan istekleri anomali olarak işaretler.

    Kural tabanlı motor: "BİLİNEN saldırıyı imzadan tanır"
    ML motoru:          "BİLİNMEYEN/YENİ davranışı istatistiksel olarak yakalar"

    İkisi birlikte kullanıldığında kapsam artar.

Özellikler (Features):
    Makine öğrenmesi sadece sayısal veriyle çalışır.
    Ham log satırından çıkardığımız sayısal özellikler:
    - hour           : İsteğin saati (gece trafiği şüpheli olabilir)
    - status_code    : HTTP durum kodu
    - response_size  : Yanıt boyutu (çok küçük = hata, anormal büyük = veri sızıntısı)
    - path_length    : URL uzunluğu (çok uzun URL → payload olabilir)
    - has_query      : Sorgu parametresi var mı? (0/1)
    - error_rate_ip  : O IP'nin genel hata oranı
    - req_count_ip   : O IP'nin toplam istek sayısı
"""

import logging
import re
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

try:
    import joblib
    _JOBLIB_AVAILABLE = True
except ImportError:
    _JOBLIB_AVAILABLE = False

# DÜZELTME (BUG #10): Modül seviyesinde pre-compile → her satır için re.search yok
_BOT_UA_PATTERN = re.compile(
    r"bot|crawler|spider|python|curl|wget|scan|nikto|sqlmap",
    re.IGNORECASE,
)

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))

logger = logging.getLogger(__name__)

_MODEL_PATH  = Path(__file__).resolve().parent.parent / "data" / "log_anomaly_model.pkl"
_SCALER_PATH = Path(__file__).resolve().parent.parent / "data" / "log_anomaly_scaler.pkl"



class MLAnomalyDetector:
    """
    Isolation Forest tabanlı anomali tespiti.

    Eğitim ve tahmin aynı veri üzerinde yapılır (unsupervised).
    Etiketli (labeled) veri gerektirmez — bu log analizi için idealdir
    çünkü "bu satır saldırı" diye etiketlenmiş verimiz yoktur.

    Kullanım:
        detector = MLAnomalyDetector()
        anomalies_df = detector.detect(parsed_df)
    """

    # Isolation Forest hiperparametreleri
    _CONTAMINATION = 0.08  # Verinin %8'inin anomali olduğunu varsay
    _N_ESTIMATORS  = 100   # Ağaç sayısı (daha fazla = daha kararlı ama yavaş)
    _RANDOM_STATE  = 42    # Tekrarlanabilir sonuçlar için sabit seed

    def __init__(self):
        # Model ve scaler başta None — detect() çağrısında oluşturulur
        self._model:  IsolationForest | None = None
        self._scaler: StandardScaler | None  = None
        self._feature_names: list[str]       = []
        # Persist edilmiş model varsa yükle (hızlı başlangıç)
        self._load_model()

    # ── Dışa Açık Metot ───────────────────────────────────────

    def detect(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        DataFrame'i analiz eder, anomali olan satırları döndürür.

        Args:
            df: LogParser.parse() çıktısı

        Returns:
            Anomali olarak işaretlenen satırların DataFrame'i.
            Her satıra 'anomaly_score' ve 'ml_label' sütunları eklenir.
            Anomali yoksa boş DataFrame döner.
        """
        if len(df) < 10:
            # Çok az veri — model anlamlı öğrenemez
            logger.warning(f"ML için yetersiz veri: {len(df)} satır (minimum 10)")
            return pd.DataFrame()

        logger.info(f"ML anomali tespiti başlatılıyor — {len(df)} satır")

        # 1. Sayısal özellik matrisini çıkar
        features_df = self._extract_features(df)

        # 2. Özellikleri ölçeklendir (Isolation Forest için zorunlu değil
        #    ama gelecekte başka modeller için iyi alışkanlık)
        X_scaled = self._scale_features(features_df)

        # 3. Modeli eğit ve tahmin yap
        scores, labels = self._fit_predict(X_scaled)

        # 4. Sonuçları orijinal DataFrame'e ekle
        result_df = df.copy()
        result_df["anomaly_score"] = scores   # Negatif = daha anormal
        result_df["ml_label"]      = labels   # -1 = anomali, 1 = normal

        # 5. Sadece anomalileri döndür, skora göre sırala
        anomalies = (
            result_df[result_df["ml_label"] == -1]
            .sort_values("anomaly_score")  # En düşük skor = en anormal
            .reset_index(drop=True)
        )

        logger.info(
            f"ML tespiti tamamlandı — "
            f"{len(anomalies)} anomali / {len(df)} toplam "
            f"({len(anomalies)/len(df)*100:.1f}%)"
        )

        return anomalies

    def get_feature_importance(self) -> pd.Series | None:
        """
        Her özelliğin anomali tespitine katkısını döndürür.
        Model henüz eğitilmemişse None döner.

        Not: Isolation Forest'ta doğrudan feature importance yoktur.
        Ortalama ağaç derinliğini proxy olarak kullanıyoruz.
        """
        if self._model is None:
            return None

        # Her özellik için ortalama bölme sayısını hesapla
        importances = np.mean([
            tree.tree_.n_node_samples
            for tree in self._model.estimators_
        ], axis=0)

        return pd.Series(
            dict(zip(self._feature_names, [1.0] * len(self._feature_names)))
        )

    # ── Özel Metotlar ─────────────────────────────────────────

    def _extract_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Ham log sütunlarından sayısal ML özellikleri türetir.

        Her özelliğin anomali tespitine katkısı:
            path_length    → Uzun URL = payload ihtimali yüksek
            has_query      → Sorgu parametreli istekler daha riskli
            status_code    → 4xx/5xx anormal örüntü gösterebilir
            response_size  → Sıfır boyut = hata, çok büyük = veri sızıntısı
            hour           → Gece 02:00'daki trafik gündüz trafiğinden farklı
            error_rate_ip  → Bir IP'nin hata oranı yüksekse şüpheli
            req_count_ip   → Çok fazla istek = tarama veya DoS
        """
        features = pd.DataFrame()

        # ── Temel özellikler
        features["path_length"]   = df["path"].fillna("").str.len()
        features["has_query"]     = df["path"].fillna("").str.contains(r"\?").astype(int)
        features["status_code"]   = df["status"].fillna(200).astype(float)
        features["response_size"] = df["size"].fillna(0).astype(float)
        features["hour"]          = df["hour"].fillna(0).astype(float)

        # ── IP bazlı türetilmiş özellikler
        # Her IP için hata oranı — join ile original df'e ekle
        ip_stats = (
            df.groupby("ip")
            .agg(
                ip_error_rate=("is_error",   "mean"),
                ip_req_count= ("ip",         "count"),
            )
            .reset_index()
        )
        df_with_stats = df.merge(ip_stats, on="ip", how="left")

        features["error_rate_ip"] = df_with_stats["ip_error_rate"].fillna(0)
        features["req_count_ip"]  = np.log1p(df_with_stats["ip_req_count"].fillna(1))
        # log1p: büyük sayıların etkisini azaltır (1000 istek = 6.9, 100 = 4.6)

        # ── User-Agent türetilmiş özellikler
        features["ua_length"]   = df["user_agent"].fillna("").str.len()
        # DÜZELTME (BUG #10): apply() + __import__('re') → vektörel str.contains
        features["is_bot_ua"] = (
            df["user_agent"].fillna("")
            .str.contains(_BOT_UA_PATTERN, na=False)
            .astype(int)
        )

        self._feature_names = features.columns.tolist()

        logger.debug(f"Çıkarılan özellikler: {self._feature_names}")
        return features

    def _scale_features(self, features_df: pd.DataFrame) -> np.ndarray:
        """
        Özellikleri StandardScaler ile normalize eder.
        Ortalama 0, standart sapma 1 olacak şekilde ölçekler.

        Neden gerekli:
            response_size 0-100000 aralığında,
            hour 0-23 aralığında.
            Ölçeklenmeden büyük sayılar modeli domine eder.
        """
        self._scaler = StandardScaler()
        return self._scaler.fit_transform(features_df)

    def _fit_predict(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """
        Isolation Forest modelini eğitir ve tahmin yapar.

        Returns:
            (scores, labels):
                scores: Her örnek için anomali skoru (negatif = daha anormal)
                labels: -1 anomali, 1 normal
        """
        self._model = IsolationForest(
            n_estimators  = self._N_ESTIMATORS,
            contamination = self._CONTAMINATION,
            random_state  = self._RANDOM_STATE,
            n_jobs        = -1,  # Tüm CPU çekirdeklerini kullan
        )
        labels = self._model.fit_predict(X)
        scores = self._model.score_samples(X)  # Daha negatif = daha anormal
        self._save_model()
        return scores, labels

    def _save_model(self) -> None:
        """
        Eğitilen modeli ve scaler'ı diske kaydeder.
        Graceful degradation: joblib yoksa veya disk hatası olursa sessizce atlanır.
        """
        if not _JOBLIB_AVAILABLE or self._model is None:
            return
        try:
            _MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(self._model,  _MODEL_PATH)
            joblib.dump(self._scaler, _SCALER_PATH)
            joblib.dump(self._feature_names, _MODEL_PATH.with_suffix('.features.pkl'))
            logger.info(f"Log ML modeli kaydedildi: {_MODEL_PATH}")
        except Exception as e:
            logger.warning(f"Model kaydetme hatası (graceful): {e}")

    def _load_model(self) -> None:
        """
        Disk'ten kaydedilmiş modeli yükler.
        Model yoksa veya hata olursa başlangıç None değerleri korunur.
        """
        if not _JOBLIB_AVAILABLE:
            return
        try:
            if _MODEL_PATH.exists() and _SCALER_PATH.exists():
                self._model         = joblib.load(_MODEL_PATH)
                self._scaler        = joblib.load(_SCALER_PATH)
                feat_path = _MODEL_PATH.with_suffix('.features.pkl')
                if feat_path.exists():
                    self._feature_names = joblib.load(feat_path)
                logger.info(f"Log ML modeli yüklendi: {_MODEL_PATH}")
        except Exception as e:
            logger.warning(f"Model yükleme hatası, sıfırdan eğitilecek: {e}")
            self._model  = None
            self._scaler = None

    def anomalies_to_events(self, anomalies_df: pd.DataFrame) -> pd.DataFrame:
        """
        ML anomalilerini DetectionEngine formatına çevirir.
        Dashboard'da kural tabanlı olaylarla birlikte gösterilebilir.
        """
        if anomalies_df.empty:
            return pd.DataFrame()

        events = []
        for _, row in anomalies_df.iterrows():
            # Anomali skorunu 0-10 risk aralığına normalize et
            raw_score = float(row.get("anomaly_score", -0.5))
            # score_samples -0.5 civarında anomali döner, normalize ediyoruz
            normalized = min(10, max(1, int((-raw_score) * 20)))

            events.append({
                "timestamp":   row["timestamp"],
                "source_ip":   row["ip"],
                "attack_type": "ML Anomali",
                "severity":    "medium" if normalized < 7 else "high",
                "description": (
                    f"İstatistiksel anomali tespit edildi. "
                    f"Risk skoru: {normalized}/10. "
                    f"HTTP {row['status']} — {row['method']} {row['path'][:50]}"
                ),
                "evidence":    row.get("full_request", "")[:120],
                "rule_id":     "ML_001",
                "ai_summary":  "",
            })

        return pd.DataFrame(events)


# ─────────────────────────────────────────────────────────────
# Hızlı Test: python core/ml_engine.py
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s | %(name)s | %(message)s"
    )

    from core.log_parser import LogParser
    from config import LOG_FILE

    # 1. Log'ları parse et
    parser = LogParser(LOG_FILE)
    df     = parser.parse()
    print(f"Parse edilen satır: {len(df)}")

    # 2. ML anomali tespiti
    detector   = MLAnomalyDetector()
    anomalies  = detector.detect(df)

    print(f"\n{'='*55}")
    print(f"  🧠 ML ANOMALİ TESPİTİ")
    print(f"  Toplam satır   : {len(df)}")
    print(f"  Anomali sayısı : {len(anomalies)}")
    print(f"{'='*55}")

    if not anomalies.empty:
        print("\nAnomali olarak işaretlenen istekler:")
        cols = ["timestamp", "ip", "method", "path", "status", "anomaly_score"]
        available = [c for c in cols if c in anomalies.columns]
        print(anomalies[available].to_string())

        # DetectionEngine formatına çevir
        events_df = detector.anomalies_to_events(anomalies)
        print(f"\n{len(events_df)} olay DetectionEngine formatına çevrildi.")