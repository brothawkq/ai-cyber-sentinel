"""
dashboard/auth.py — Dashboard Kimlik Doğrulama
═══════════════════════════════════════════════
Streamlit session_state tabanlı basit şifre koruması.

Özellikler:
    - Şifre SHA-256 ile hash'lenir, .env'de düz metin saklanmaz
    - Hatalı giriş sayacı — 5 denemede 60 sn bekleme
    - Şifre ayarlanmamışsa auth otomatik devre dışı (geliştirme modu)

Kurulum:
    .env dosyasına ekle:
        DASHBOARD_PASSWORD=güçlü_şifreniz

Kullanım:
    from dashboard.auth import require_login
    require_login()   # app.py main() fonksiyonunun başına ekle
"""

import hashlib
import logging
import time
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
logger = logging.getLogger(__name__)

_MAX_ATTEMPTS = 5
_LOCKOUT_SEC  = 60


def _hash(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def _get_stored_hash() -> str | None:
    import os
    raw = os.getenv("DASHBOARD_PASSWORD", "").strip()
    if not raw:
        return None
    if len(raw) == 64 and all(c in "0123456789abcdef" for c in raw.lower()):
        return raw.lower()
    return _hash(raw)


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

    now       = time.time()
    locked_at = st.session_state["auth_locked_at"]
    attempts  = st.session_state["auth_attempts"]
    locked    = locked_at > 0 and (now - locked_at) < _LOCKOUT_SEC
    remaining = int(_LOCKOUT_SEC - (now - locked_at)) if locked else 0

    _render_login_form(locked, remaining, attempts, stored_hash)
    st.stop()


def _render_login_form(locked, remaining, attempts, stored_hash):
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
            if _hash(password) == stored_hash:
                st.session_state["auth_logged_in"] = True
                st.session_state["auth_attempts"]  = 0
                st.session_state["auth_locked_at"] = 0.0
                logger.info("Dashboard: Başarılı giriş")
                st.rerun()
            else:
                new_att = attempts + 1
                st.session_state["auth_attempts"] = new_att
                logger.warning(f"Dashboard: Başarısız giriş #{new_att}")
                if new_att >= _MAX_ATTEMPTS:
                    st.session_state["auth_locked_at"] = time.time()
                    st.error(
                        f"🔒 {_MAX_ATTEMPTS} başarısız deneme. "
                        f"{_LOCKOUT_SEC} saniye kilitlendi.",
                        icon="🚨"
                    )
                else:
                    st.error(
                        f"❌ Yanlış şifre. "
                        f"({_MAX_ATTEMPTS - new_att} deneme hakkı kaldı)",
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
    return _hash(plain)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Kullanım: python dashboard/auth.py <şifre>")
        print("Çıktıyı .env dosyasına ekleyin: DASHBOARD_PASSWORD=<hash>")
    else:
        h = hash_password(sys.argv[1])
        print(f"\nDASHBOARD_PASSWORD={h}\n")
        print("Bu satırı .env dosyasına kopyala.")
