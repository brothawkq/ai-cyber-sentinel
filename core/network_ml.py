"""
core/network_ml.py — Katman 1 ML: Ağ Anomali Tespiti
══════════════════════════════════════════════════════
NetworkMonitor'dan gelen bağlantı snapshot'larını
Isolation Forest ile analiz eder.

Log parser'daki MLAnomalyDetector'dan FARKLI:
  - O: HTTP log satırlarını analiz eder (path, status, UA)
  - Bu: Ağ bağlantı metriklerini analiz eder (port sayısı,
        dış IP sayısı, bağlantı hızı, trafik hacmi)
"""

import logging
from datetime import datetime, timezone
from collections import deque

import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
try:
    import joblib
    _JOBLIB_OK = True
except ImportError:
    _JOBLIB_OK = False

logger = logging.getLogger(__name__)


class NetworkAnomalyDetector:
    """
    Zaman pencereli Isolation Forest.

    Her snapshot bir vektördür:
        [total_conns, external_conns, unique_remote_ips,
         new_conns_delta, bytes_sent_delta, bytes_recv_delta,
         hour_of_day, suspicious_port_count]

    N snapshot biriktikten sonra model eğitilir.
    Yeni snapshot bu modelle puanlanır.
    Puan eşiğin altındaysa anomali ilan edilir.
    """

    # Model dosyası — yeniden baslatmada sifirdan ogrenmesin
    _MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "net_anomaly_model.pkl"

    MIN_SAMPLES   = 20       # Model için minimum snapshot sayısı
    WINDOW_SIZE   = 100      # Kaç snapshot tutulacak
    SCORE_THRESH  = -0.55    # Bu değerin altı anomali
    CONTAMINATION = 0.05     # Beklenen anomali oranı %5

    def __init__(self):
        self._history: deque = deque(maxlen=self.WINDOW_SIZE)
        self._model: IsolationForest | None = None
        self._scaler: StandardScaler | None = None
        self._prev_bytes_sent: int = 0
        self._prev_bytes_recv: int = 0
        self._trained = False
        # Önceki oturumdan model varsa yükle
        self._load_model()

    def add_snapshot(self, snapshot: dict) -> dict | None:
        """
        Yeni bir network snapshot'ı ekler.
        Anomali tespit edilirse olay dict'i döndürür, yoksa None.

        snapshot formatı (system_monitor'dan gelir):
            {total_connections, external_conns, unique_remote,
             bytes_sent_mb, bytes_recv_mb, open_ports, ...}
        """
        import psutil
        try:
            stats = psutil.net_io_counters()
            bytes_sent = stats.bytes_sent
            bytes_recv = stats.bytes_recv
        except Exception:
            bytes_sent = 0
            bytes_recv = 0

        sent_delta = max(0, bytes_sent - self._prev_bytes_sent)
        recv_delta = max(0, bytes_recv - self._prev_bytes_recv)
        self._prev_bytes_sent = bytes_sent
        self._prev_bytes_recv = bytes_recv

        now = datetime.now(timezone.utc)

        # Şüpheli port bağlantı sayısını say
        from core.network_monitor import SUSPICIOUS_PORTS
        sus_port_count = sum(
            1 for c in snapshot.get("active_connections", [])
            if c.get("remote_port") in SUSPICIOUS_PORTS
        )

        vector = {
            "timestamp":         now,
            "total_conns":       snapshot.get("total_connections", 0),
            "external_conns":    len(snapshot.get("active_connections", [])),
            "unique_remote_ips": len({
                c["remote_ip"] for c in snapshot.get("active_connections", [])
            }),
            "open_port_count":   len(snapshot.get("open_ports", [])),
            "bytes_sent_kb":     sent_delta / 1024,
            "bytes_recv_kb":     recv_delta / 1024,
            "hour":              now.hour,
            "sus_port_count":    sus_port_count,
        }

        self._history.append(vector)

        # Yeterli veri yoksa henüz analiz etme
        if len(self._history) < self.MIN_SAMPLES:
            logger.debug(
                f"ML: {len(self._history)}/{self.MIN_SAMPLES} snapshot bekleniyor"
            )
            return None

        # Her 10 snapshot'ta modeli yeniden eğit
        if len(self._history) % 10 == 0 or not self._trained:
            self._train()

        if not self._trained:
            return None

        return self._score_latest(vector)

    def _train(self) -> None:
        """Geçmiş snapshot'larla modeli eğitir."""
        try:
            X = self._to_feature_matrix(list(self._history))
            self._scaler = StandardScaler()
            X_scaled     = self._scaler.fit_transform(X)
            self._model  = IsolationForest(
                n_estimators  = 100,
                contamination = self.CONTAMINATION,
                random_state  = 42,
                n_jobs        = -1,
            )
            self._model.fit(X_scaled)
            self._trained = True
            logger.debug(f"NetworkML modeli eğitildi — {len(self._history)} örnek")
            self._save_model()
        except Exception as e:
            logger.error(f"NetworkML eğitim hatası: {e}")

    def _score_latest(self, vector: dict) -> dict | None:
        """Son snapshot'ı puanlar, anomaliyse olay döndürür."""
        try:
            X       = self._to_feature_matrix([vector])
            X_sc    = self._scaler.transform(X)
            score   = float(self._model.score_samples(X_sc)[0])
            label   = int(self._model.predict(X_sc)[0])

            if label == -1 and score < self.SCORE_THRESH:
                risk = min(10, max(1, int((-score) * 15)))
                return {
                    "timestamp":   pd.Timestamp(vector["timestamp"]),
                    "source_ip":   "localhost",
                    "attack_type": "ML: Anormal Ağ Davranışı",
                    "severity":    "high" if risk >= 7 else "medium",
                    "description": (
                        f"Ağ trafiğinde istatistiksel anomali tespit edildi. "
                        f"Risk skoru: {risk}/10. "
                        f"Dış bağlantı: {vector['external_conns']}, "
                        f"Unique IP: {vector['unique_remote_ips']}"
                    ),
                    "evidence":    (
                        f"Anomali skoru: {score:.3f} | "
                        f"Toplam bağlantı: {vector['total_conns']} | "
                        f"Gönderilen: {vector['bytes_sent_kb']:.1f}KB | "
                        f"Alınan: {vector['bytes_recv_kb']:.1f}KB"
                    ),
                    "rule_id":    "NET_ML_001",
                    "ai_summary": "",
                }
        except Exception as e:
            logger.error(f"NetworkML skor hatası: {e}")
        return None

    def _save_model(self) -> None:
        """Egitilmis modeli diske kaydet (graceful — hata olursa devam et)."""
        if not _JOBLIB_OK or self._model is None:
            return
        try:
            self._MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(
                {"model": self._model, "scaler": self._scaler, "trained": True},
                self._MODEL_PATH,
            )
            logger.debug(f"NetworkML model kaydedildi: {self._MODEL_PATH}")
        except Exception as e:
            logger.warning(f"NetworkML model kayit hatasi: {e}")

    def _load_model(self) -> None:
        """Disk'ten onceki modeli yukle (graceful — dosya yoksa sifirdan baslar)."""
        if not _JOBLIB_OK or not self._MODEL_PATH.exists():
            return
        try:
            data = joblib.load(self._MODEL_PATH)
            self._model   = data["model"]
            self._scaler  = data["scaler"]
            self._trained = data.get("trained", False)
            logger.info(f"NetworkML model yuklenidi: {self._MODEL_PATH}")
        except Exception as e:
            logger.warning(f"NetworkML model yuklenemedi, sifirdan baslanacak: {e}")

    @staticmethod
    def _to_feature_matrix(vectors: list[dict]) -> np.ndarray:
        cols = [
            "total_conns", "external_conns", "unique_remote_ips",
            "open_port_count", "bytes_sent_kb", "bytes_recv_kb",
            "hour", "sus_port_count",
        ]
        return np.array([[v.get(c, 0) for c in cols] for v in vectors], dtype=float)