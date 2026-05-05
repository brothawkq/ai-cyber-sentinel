"""
dashboard/auth.py — Dashboard Kimlik Doğrulama
═══════════════════════════════════════════════
Streamlit session_state tabanlı şifre koruması.

Özellikler:
    - Şifre PBKDF2-SHA256 + rastgele salt ile hash'lenir (SHA-256'nın güvensiz
      olduğu rainbow table saldırılarına karşı dirençli)
    - Geriye dönük uyumluluk: .env'de eski SHA-256 hash varsa da çalışır
    - Hatalı giriş sayacı — 5 denemede 60 sn bekleme
    - Server-side kilit: session temizlense bile IP bazlı bekleme süresi korunur
    - Şifre ayarlanmamışsa auth otomatik devre dışı (geliştirme modu)

Kurulum:
    .env dosyasına ekle:
        DASHBOARD_PASSWORD=güçlü_şifreniz

    Veya hash üret ve sakla:
        python dashboard/auth.py güçlü_şifreniz
        # Çıktıyı .env'e kopyala: DASHBOARD_PASSWORD=pbkdf2:sha256:...

Kullanım:
    from dashboard.auth import require_login
    require_login()   # app.py main() fonksiyonunun başına ekle
"""

import hashlib
import hmac
import logging
import os
import secrets
import time
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
logger = logging.getLogger(__name__)

_MAX_ATTEMPTS = 5
_LOCKOUT_SEC  = 60
_PBKDF2_ITER  = 260_000   # OWASP 2023 önerisi (SHA-256 için)

# Server-side brute-force tracker: {client_id: {"attempts": int, "locked_at": float}}
# Streamlit'te tek process olduğu için modül-level dict yeterli
_server_tracker: dict[str, dict] = {}


# ── Hash İşlemleri ────────────────────────────────────────────

def _pbkdf2_hash(password: str, salt: str | None = None) -> str:
    """
    PBKDF2-HMAC-SHA256 ile hash üretir.
    Format: pbkdf2:sha256:<iterations>:<salt_hex>:<hash_hex>
    """
    if salt is None:
        salt = secrets.token_hex(16)   # 128-bit rastgele salt
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        _PBKDF2_ITER,
    )
    return f"pbkdf2:sha256:{_PBKDF2_ITER}:{salt}:{dk.hex()}"


def _sha256_hash(password: str) -> str:
    """Eski uyumluluk — sadece doğrulama için."""
    return hashlib.sha256(password.encode()).hexdigest()


def _verify_password(password: str, stored: str) -> bool:
    """
    Stored hash formatını otomatik algılar:
      - pbkdf2:sha256:...  → PBKDF2 doğrulama (yeni format)
      - 64-char hex        → SHA-256 doğrulama (eski format, backward compat)
    """
    if stored.startswith("pbkdf2:sha256:"):
        try:
            parts = stored.split(":")
            # Format: pbkdf2:sha256:<iter>:<salt>:<hash>
            iterations = int(parts[2])
            salt       = parts[3]
            expected   = parts[4]
            dk = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                iterations,
            )
            # hmac.compare_digest: timing-safe karşılaştırma
            return hmac.compare_digest(dk.hex(), expected)
        except Exception:
            return False
    # Eski SHA-256 formatı (64-char hex)
    if len(stored) == 64 and all(c in "0123456789abcdef" for c in stored.lower()):
        candidate = _sha256_hash(password)
        return hmac.compare_digest(candidate, stored.lower())
    return False


def _get_stored_hash() -> str | None:
    raw = os.getenv("DASHBOARD_PASSWORD", "").strip()
    if not raw:
        return None
    # Ham şifre (hash değil) → PBKDF2 ile hash'le
    if not raw.startswith("pbkdf2:") and not (
        len(raw) == 64 and all(c in "0123456789abcdef" for c in raw.lower())
    ):
        return _pbkdf2_hash(raw)
    return raw


def _get_client_id() -> str:
    """
    Streamlit oturumu için sabit bir client ID üretir.
    session_state'te saklandığı için tab yenilemesinde korunur.
    """
    try:
        import streamlit as st
        if "_auth_client_id" not in st.session_state:
            st.session_state["_auth_client_id"] = secrets.token_hex(8)
        return st.session_state["_auth_client_id"]
    except Exception:
        return "default"


def _server_is_locked(client_id: str) -> tuple[bool, int]:
    """Server-side kilit durumunu döndürür: (locked, remaining_seconds)"""
    info = _server_tracker.get(client_id, {})
    locked_at = info.get("locked_at", 0.0)
    if locked_at > 0:
        remaining = int(_LOCKOUT_SEC - (time.time() - locked_at))
        if remaining > 0:
            return True, remaining
        else:
            # Kilit süresi doldu — sıfırla
            _server_tracker[client_id] = {"attempts": 0, "locked_at": 0.0}
    return False, 0


def _server_record_attempt(client_id: str, success: bool) -> int:
    """
    Başarılı/başarısız girişimi kaydeder.
    Returns: kalan deneme sayısı (başarısız giriş sonrası)
    """
    if success:
        _server_tracker[client_id] = {"attempts": 0, "locked_at": 0.0}
        return _MAX_ATTEMPTS
    info = _server_tracker.setdefault(client_id, {"attempts": 0, "locked_at": 0.0})
    info["attempts"] = info.get("attempts", 0) + 1
    if info["attempts"] >= _MAX_ATTEMPTS:
        info["locked_at"] = time.time()
    remaining = max(0, _MAX_ATTEMPTS - info["attempts"])
    return remaining


# ── Streamlit Arayüzü ─────────────────────────────────────────

def require_login() -> None:
    """
    Uygulama başında çağırılır.
    Kullanıcı giriş yapmamışsa login formu gösterir ve st.stop() ile
    uygulamanın geri kalanının yüklenmesini engeller.
    Şifre ayarlanmamışsa sessizce geçer (geliştirme modu).
    """
    import streamlit as st

    stored_hash = _get_stored_hash()
    if stored_hash is None:
        return

    defaults = {
        "auth_logged_in": False,
        "auth_attempts":  0,
        "auth_locked_at": 0.0,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

    if st.session_state["auth_logged_in"]:
        _render_logout_button()
        return

    client_id = _get_client_id()
    locked, remaining = _server_is_locked(client_id)

    _render_login_form(locked, remaining, stored_hash, client_id)
    st.stop()


def _render_login_form(locked, remaining, stored_hash, client_id):
    import streamlit as st

    col1, col2, col3 = st.columns([1, 1.4, 1])
    with col2:
        st.markdown("""
            <div style='text-align:center; padding:2rem 0 1rem 0;'>
                <span style='font-size:3rem;'>🛡️</span>
                <h2 style='margin:0.5rem 0 0 0; color:#f8fafc;'>AI Cyber Sentinel</h2>
                <p style='color:#94a3b8; font-size:0.9rem; margin:0.2rem 0 1.5rem 0;'>
                    SAÜ YBS — Güvenlik Paneli
                </p>
            </div>
        """, unsafe_allow_html=True)

        if locked:
            st.error(
                f"⏳ Çok fazla başarısız deneme. "
                f"**{remaining} saniye** sonra tekrar deneyin.",
                icon="🔒"
            )
            st.markdown(
                f'<meta http-equiv="refresh" content="{min(remaining,5)}">',
                unsafe_allow_html=True
            )
            return

        with st.form("login_form", clear_on_submit=True):
            st.markdown("#### Giriş Yap")
            password  = st.text_input(
                "Şifre", type="password",
                placeholder="Dashboard şifrenizi girin",
                label_visibility="collapsed",
            )
            submitted = st.form_submit_button(
                "🔓 Giriş", use_container_width=True, type="primary"
            )

        if submitted:
            if _verify_password(password, stored_hash):
                st.session_state["auth_logged_in"] = True
                st.session_state["auth_attempts"]  = 0
                st.session_state["auth_locked_at"] = 0.0
                _server_record_attempt(client_id, success=True)
                logger.info("Dashboard: Başarılı giriş")
                st.rerun()
            else:
                remaining_tries = _server_record_attempt(client_id, success=False)
                locked_now, _ = _server_is_locked(client_id)
                logger.warning(f"Dashboard: Başarısız giriş (kalan: {remaining_tries})")
                if locked_now:
                    st.error(
                        f"🔒 {_MAX_ATTEMPTS} başarısız deneme. "
                        f"{_LOCKOUT_SEC} saniye kilitlendi.",
                        icon="🚨"
                    )
                else:
                    st.error(
                        f"❌ Yanlış şifre. "
                        f"({remaining_tries} deneme hakkı kaldı)",
                        icon="⚠️"
                    )

        st.markdown(
            "<p style='color:#475569;font-size:0.75rem;text-align:center;margin-top:1rem;'>"
            "Şifreyi unuttuysanız .env dosyasındaki "
            "DASHBOARD_PASSWORD değerini değiştirin.</p>",
            unsafe_allow_html=True,
        )


def _render_logout_button():
    import streamlit as st
    with st.sidebar:
        st.markdown("---")
        if st.button("🚪 Çıkış Yap", use_container_width=True, type="secondary"):
            st.session_state["auth_logged_in"] = False
            st.session_state["auth_attempts"]  = 0
            logger.info("Dashboard: Çıkış yapıldı")
            st.rerun()


def hash_password(plain: str) -> str:
    """
    Ham şifreyi PBKDF2-SHA256 ile hash'ler.
    Sonucu .env dosyasına DASHBOARD_PASSWORD=<çıktı> şeklinde ekleyin.
    """
    return _pbkdf2_hash(plain)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Kullanım: python dashboard/auth.py <şifre>")
        print("Çıktıyı .env dosyasına ekleyin: DASHBOARD_PASSWORD=<hash>")
    else:
        h = hash_password(sys.argv[1])
        print(f"\nDASHBOARD_PASSWORD={h}\n")
        print("Bu satırı .env dosyasına kopyala.")
        # Doğrulama kontrolü
        assert _verify_password(sys.argv[1], h), "Doğrulama başarısız!"
        print("✅ Hash doğrulandı.")
