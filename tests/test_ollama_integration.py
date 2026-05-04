"""
tests/test_ollama_integration.py — Ollama Entegrasyon Testi
═══════════════════════════════════════════════════════════
Çalıştır:
    python tests/test_ollama_integration.py

Test 1: Bağlantı kontrolü
Test 2: Başarılı llama3 analizi
Test 3: Graceful Degradation (servis kapalıyken çökme yok)
Test 4: Batch analiz (5 olay, öncelik sırası)
Test 5: DetectionEngine entegrasyonu
"""

import sys, os, time, logging, importlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
logging.basicConfig(level=logging.WARNING)

from core.ai_analyzer import OllamaAnalyzer, AnalysisRequest, AnalysisResult

passed = 0; failed = 0

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  ✅ {name}"); passed += 1
    else:
        print(f"  ❌ {name}" + (f" → {detail}" if detail else "")); failed += 1

def req(attack="SQL Injection", ip="10.0.0.1",
        ev="/page?id=1 UNION SELECT *", rid="SQLI_001", sev="critical"):
    return AnalysisRequest(attack_type=attack, source_ip=ip,
                           evidence=ev, rule_id=rid, severity=sev)

# ── TEST 1: Bağlantı ─────────────────────────────────────────
def test_connection():
    print("\n── TEST 1: Bağlantı Kontrolü ────────────────────")
    a = OllamaAnalyzer()
    available = a.is_available()
    print(f"  Ollama erişilebilir: {available}")
    check("is_available() bool döndü", isinstance(available, bool))
    if available:
        import requests as rq
        models = [m["name"] for m in rq.get(
            "http://localhost:11434/api/tags", timeout=3
        ).json().get("models", [])]
        print(f"  Yüklü modeller: {models}")
        check("llama3 mevcut", any("llama3" in m for m in models),
              "Terminal: ollama pull llama3")
    else:
        check("Kapalıyken False döndü (crash yok)", True)
    return available

# ── TEST 2: Başarılı Analiz ───────────────────────────────────
def test_analysis(available):
    print("\n── TEST 2: LLM Analizi ──────────────────────────")
    if not available:
        print("  ⏭  Ollama kapalı — atlandı"); return
    a = OllamaAnalyzer()
    t0 = time.time()
    r  = a.analyze(req())
    dt = time.time() - t0
    check("AnalysisResult döndü",     isinstance(r, AnalysisResult))
    check("success=True",             r.success, r.error)
    check("summary dolu",             len(r.summary) > 0)
    check("risk_score 1-10",          1 <= r.risk_score <= 10, str(r.risk_score))
    check("mitigations liste",        isinstance(r.mitigations, list))
    check("Yanıt < 30s",              dt < 30, f"{dt:.1f}s")
    if r.success:
        print(f"\n  📝 Özet     : {r.summary[:120]}...")
        print(f"  🎯 Risk     : {r.risk_score}/10")
        for m in r.mitigations[:2]: print(f"     • {m}")

# ── TEST 3: Graceful Degradation ──────────────────────────────
def test_graceful_degradation():
    print("\n── TEST 3: Graceful Degradation ─────────────────")
    os.environ["OLLAMA_BASE_URL"] = "http://localhost:19999"  # olmayan port
    os.environ["OLLAMA_ENABLED"]  = "true"
    import config; importlib.reload(config)
    import core.ai_analyzer as ai_mod; importlib.reload(ai_mod)
    from core.ai_analyzer import OllamaAnalyzer as OA2, AnalysisRequest as AR2
    try:
        r = OA2().analyze(AR2(attack_type="XSS", source_ip="1.2.3.4",
                              evidence="<script>", rule_id="XSS_001", severity="high"))
        check("Hata fırlatmadı",    True)
        check("success=False",      not r.success)
        check("summary=''",         r.summary == "")
        check("error mesajı var",   len(r.error) > 0)
        print(f"  Hata: {r.error[:70]}")
    except Exception as e:
        check("Hata fırlatmadı", False, str(e))
    finally:
        os.environ.pop("OLLAMA_BASE_URL", None)
        os.environ.pop("OLLAMA_ENABLED",  None)
        importlib.reload(config); importlib.reload(ai_mod)

# ── TEST 4: Batch Analiz ──────────────────────────────────────
def test_batch(available):
    print("\n── TEST 4: Batch Analiz ─────────────────────────")
    reqs = [
        req("SQL Injection",      "10.0.0.1", sev="critical"),
        req("Path Traversal",     "10.0.0.2", sev="high"),
        req("Brute Force",        "10.0.0.3", sev="high"),
        req("XSS",                "10.0.0.4", sev="high"),
        req("Local File Inclusion","10.0.0.5", sev="critical"),
    ]
    a = OllamaAnalyzer()
    t0 = time.time()
    results = a.analyze_batch(reqs)
    dt = time.time() - t0
    check("Liste döndü",              isinstance(results, list))
    check("Max 5 sonuç",              len(results) <= 5)
    check("Hepsi AnalysisResult",     all(isinstance(x, AnalysisResult) for x in results))
    ok = sum(1 for x in results if x.success)
    print(f"  Başarılı: {ok}/{len(results)} | Süre: {dt:.1f}s")
    if available and results:
        check("Critical önce geldi",
              results[0].rule_id in ["SQLI_001","LFI_001"])

# ── TEST 5: DetectionEngine entegrasyonu ─────────────────────
def test_engine_integration():
    print("\n── TEST 5: DetectionEngine Entegrasyonu ─────────")
    from core.log_parser import LogParser
    from core.detection_engine import DetectionEngine
    from config import LOG_FILE
    df     = LogParser(LOG_FILE).parse()
    alerts = DetectionEngine().analyze(df)
    check("DetectionEngine çalıştı",       not alerts.empty)
    check("ai_summary sütunu var",         "ai_summary" in alerts.columns)
    check("Ollama kapalıyken çökmedi",     not alerts.empty)
    ai = alerts["ai_summary"].fillna("")
    print(f"  {len(alerts)} uyarı, {(ai!='').sum()} AI özeti")

# ── Ana akış ─────────────────────────────────────────────────
if __name__ == "__main__":
    print("═"*55)
    print("  🤖 OLLAMA ENTEGRASYON TESTİ")
    print("═"*55)
    available = test_connection()
    test_analysis(available)
    test_graceful_degradation()
    test_batch(available)
    test_engine_integration()
    print(f"""
═══════════════════════════════════════════
  ✅ Geçen     : {passed}
  ❌ Başarısız : {failed}
  📊 Toplam   : {passed + failed}
═══════════════════════════════════════════""")
    if not available:
        print("  ℹ️  Kurulum: ollama pull llama3 → .env: OLLAMA_ENABLED=true")
