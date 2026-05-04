"""
core/ai_analyzer.py — Ollama LLM Entegrasyonu
══════════════════════════════════════════════
Sorumluluk:
    DetectionEngine'in tespit ettiği olayları yerel bir
    LLM'e (Ollama) gönderir ve Türkçe analiz raporu alır.

Tasarım Kararı — Graceful Degradation:
    Ollama kurulu değilse veya model yanıt vermezse
    sistem çökmez; kural tabanlı tespit sonuçları
    ai_summary alanı boş kalarak döner.

Ollama Kurulum (kullanıcı makinesinde):
    1. https://ollama.com adresinden kur
    2. Terminal: ollama pull llama3
    3. .env dosyasında: OLLAMA_ENABLED=true

Desteklenen modeller:
    llama3, mistral, phi3, gemma — config.py'den değiştirilebilir
"""

import logging
from dataclasses import dataclass
from pathlib import Path

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from config import OLLAMA_BASE_URL, OLLAMA_MODEL, OLLAMA_ENABLED

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────
# Analiz İsteği ve Yanıt Yapıları
# ─────────────────────────────────────────────────────────────

@dataclass
class AnalysisRequest:
    """LLM'e gönderilecek tek bir olay isteği."""
    attack_type: str
    source_ip:   str
    evidence:    str
    rule_id:     str
    severity:    str


@dataclass
class AnalysisResult:
    """LLM'den gelen analiz sonucu."""
    rule_id:     str
    summary:     str        # Kısa Türkçe açıklama
    risk_score:  int        # 1-10 arası risk puanı (LLM'in tahminli)
    mitigations: list[str]  # Önerilen önlemler listesi
    success:     bool       # API başarılı mıydı?
    error:       str = ""   # Hata varsa mesajı


# ─────────────────────────────────────────────────────────────
# Ana Sınıf
# ─────────────────────────────────────────────────────────────

class OllamaAnalyzer:
    """
    Ollama API ile yerel LLM iletişimini yönetir.

    Kullanım:
        analyzer = OllamaAnalyzer()
        if analyzer.is_available():
            result = analyzer.analyze(request)
            print(result.summary)
    """

    # LLM'den istediğimiz çıktı formatı — sabit bir şablon
    # Prompt mühendisliği: JSON formatını zorluyoruz ki parse edebilelim
    _SYSTEM_PROMPT = """Sen kıdemli bir siber güvenlik uzmanısın.
Sana verilen saldırı olayını analiz et ve SADECE aşağıdaki JSON formatında yanıt ver.
Başka hiçbir şey yazma, sadece JSON:

{
  "summary": "2-3 cümlelik Türkçe teknik açıklama",
  "risk_score": <1-10 arası integer>,
  "mitigations": ["önlem 1", "önlem 2", "önlem 3"]
}"""

    _USER_PROMPT_TEMPLATE = """Saldırı Türü: {attack_type}
Kaynak IP: {source_ip}
Şiddet: {severity}
Kural ID: {rule_id}
Kanıt/URL: {evidence}

Bu olayı analiz et:"""

    def __init__(self):
        self._client = None
        self._model  = OLLAMA_MODEL
        self._available: bool | None = None  # None = henüz test edilmedi

    # ── Dışa Açık Metotlar ────────────────────────────────────

    def is_available(self) -> bool:
        """
        Ollama'nın erişilebilir olup olmadığını kontrol eder.
        Sonucu önbelleğe alır — her seferinde ağ çağrısı yapmaz.
        """
        if not OLLAMA_ENABLED:
            return False

        if self._available is not None:
            return self._available  # Önbellekten dön

        self._available = self._test_connection()
        return self._available

    def analyze(self, request: AnalysisRequest) -> AnalysisResult:
        """
        Tek bir olayı LLM ile analiz eder.

        Args:
            request: Analiz edilecek olay bilgileri

        Returns:
            AnalysisResult: LLM yanıtı veya hata durumunda fallback sonuç
        """
        if not self.is_available():
            return AnalysisResult(
                rule_id=request.rule_id,
                summary="",
                risk_score=0,
                mitigations=[],
                success=False,
                error="Ollama kullanılamıyor (OLLAMA_ENABLED=false veya bağlantı hatası)",
            )

        return self._call_ollama(request)

    def analyze_batch(self, requests: list[AnalysisRequest]) -> list[AnalysisResult]:
        """
        Birden fazla olayı sırayla analiz eder.
        API'yi bunaltmamak için maksimum 5 olay işler.

        Args:
            requests: Analiz edilecek olaylar listesi

        Returns:
            Her olaya karşılık gelen sonuçlar listesi
        """
        # Sadece kritik ve high severity olanları önceliklendir
        priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        sorted_requests = sorted(
            requests,
            key=lambda r: priority_order.get(r.severity, 9)
        )[:5]  # Max 5 — Ollama yerel model, paralel çok istek yavaşlatır

        results = []
        for req in sorted_requests:
            result = self.analyze(req)
            results.append(result)
            logger.debug(f"Analiz edildi: {req.rule_id} — başarı: {result.success}")

        return results

    # ── Özel Metotlar ─────────────────────────────────────────

    def _test_connection(self) -> bool:
        """
        Ollama sunucusuna bağlantı testi yapar.
        Model listesini çekmeye çalışır.
        """
        try:
            import requests as req_lib
            response = req_lib.get(
                f"{OLLAMA_BASE_URL}/api/tags",
                timeout=3,
            )
            if response.status_code == 200:
                models = [m["name"] for m in response.json().get("models", [])]
                logger.info(f"Ollama bağlantısı başarılı. Mevcut modeller: {models}")
                return True
            return False
        except Exception as e:
            logger.warning(f"Ollama bağlantı testi başarısız: {e}")
            return False

    def _call_ollama(self, request: AnalysisRequest) -> AnalysisResult:
        """
        Ollama REST API'ye istek gönderir, yanıtı parse eder.
        JSON parse başarısız olursa ham metni summary'ye koyar.
        """
        import json
        try:
            import requests as req_lib
        except ImportError:
            return AnalysisResult(
                rule_id=request.rule_id, summary="", risk_score=0,
                mitigations=[], success=False,
                error="requests kütüphanesi yüklü değil: pip install requests"
            )

        user_prompt = self._USER_PROMPT_TEMPLATE.format(
            attack_type=request.attack_type,
            source_ip=request.source_ip,
            severity=request.severity,
            rule_id=request.rule_id,
            evidence=request.evidence[:200],  # Çok uzun kanıtı kırp
        )

        payload = {
            "model":  self._model,
            "stream": False,  # Tek seferde tam yanıt al
            "messages": [
                {"role": "system", "content": self._SYSTEM_PROMPT},
                {"role": "user",   "content": user_prompt},
            ],
        }

        try:
            response = req_lib.post(
                f"{OLLAMA_BASE_URL}/api/chat",
                json=payload,
                timeout=30,  # Yerel model yavaş olabilir
            )
            response.raise_for_status()
            raw_text = response.json()["message"]["content"].strip()

            return self._parse_llm_response(raw_text, request.rule_id)

        except req_lib.exceptions.Timeout:
            logger.warning(f"Ollama zaman aşımı: {request.rule_id}")
            return AnalysisResult(
                rule_id=request.rule_id, summary="", risk_score=0,
                mitigations=[], success=False, error="Zaman aşımı (30s)"
            )
        except Exception as e:
            logger.error(f"Ollama API hatası: {e}")
            return AnalysisResult(
                rule_id=request.rule_id, summary="", risk_score=0,
                mitigations=[], success=False, error=str(e)
            )

    def _parse_llm_response(self, raw_text: str, rule_id: str) -> AnalysisResult:
        """
        LLM'den gelen metni JSON olarak parse eder.
        JSON geçersizse ham metni summary alanına koyar (graceful fallback).
        """
        import json

        # JSON fence'leri temizle (model bazen ```json ... ``` ekler)
        cleaned = raw_text.strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.split("```")[1]
            if cleaned.startswith("json"):
                cleaned = cleaned[4:]
        cleaned = cleaned.strip()

        try:
            data = json.loads(cleaned)
            return AnalysisResult(
                rule_id     = rule_id,
                summary     = data.get("summary", ""),
                risk_score  = int(data.get("risk_score", 5)),
                mitigations = data.get("mitigations", []),
                success     = True,
            )
        except (json.JSONDecodeError, ValueError):
            # JSON parse başarısız — ham metni özet olarak kullan
            logger.debug(f"JSON parse başarısız, ham metin kullanılıyor: {rule_id}")
            return AnalysisResult(
                rule_id     = rule_id,
                summary     = raw_text[:500],  # Çok uzunsa kırp
                risk_score  = 5,
                mitigations = [],
                success     = True,  # API çağrısı başarılıydı, sadece format beklenmedi
            )


# ─────────────────────────────────────────────────────────────
# Hızlı Test: python core/ai_analyzer.py
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s | %(name)s | %(message)s"
    )

    analyzer = OllamaAnalyzer()

    print(f"Ollama kullanılabilir mi? → {analyzer.is_available()}")

    if analyzer.is_available():
        req = AnalysisRequest(
            attack_type="SQL Injection",
            source_ip="198.51.100.77",
            evidence="/page?id=1 UNION SELECT username,password FROM users--",
            rule_id="SQLI_001",
            severity="critical",
        )
        result = analyzer.analyze(req)
        print(f"\n{'='*55}")
        print(f"  Özet      : {result.summary}")
        print(f"  Risk Puan : {result.risk_score}/10")
        print(f"  Önlemler  :")
        for m in result.mitigations:
            print(f"    • {m}")
    else:
        print("\nℹ️  Ollama çalışmıyor. Test için .env dosyasına OLLAMA_ENABLED=true ekle")
        print("   ve 'ollama pull llama3' komutunu çalıştır.")