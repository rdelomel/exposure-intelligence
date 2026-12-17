"""Static checks for the Aussie Breach Watch public UI.

The page is a single static file; these tests guard the brand, the
plain-English identification flow, and the element IDs / API endpoints
the inline script depends on.
"""

from pathlib import Path

PUBLIC = Path(__file__).resolve().parents[1] / "public"
INDEX = (PUBLIC / "index.html").read_text(encoding="utf-8")
ADMIN = (PUBLIC / "admin.html").read_text(encoding="utf-8")
PRIVACY = (PUBLIC / "privacy.html").read_text(encoding="utf-8")
TERMS = (PUBLIC / "terms.html").read_text(encoding="utf-8")
FAQ = (PUBLIC / "faq.html").read_text(encoding="utf-8")
ACCOUNT = (PUBLIC / "account.html").read_text(encoding="utf-8")


def test_brand_and_logo_present():
    assert "Aussie Breach Watch" in INDEX
    assert "Know where your data surfaced" in INDEX
    assert "/assets/aussie-data-watch-logo.svg" in INDEX
    assert (PUBLIC / "assets" / "aussie-data-watch-logo.svg").exists()
    assert "Aussie Breach Watch" in ADMIN


def test_identification_flow_explained_in_plain_english():
    for phrase in (
        "Sign in with your email",
        "proves you control that inbox",
        "Add the details you want checked",
        "does <strong>not</strong> prove they all belong to the same person",
        "Review your results",
        "expire four hours",
    ):
        assert phrase in INDEX, phrase


def test_dev_and_privacy_warnings_preserved():
    for phrase in (
        "fictional test fixtures only",
        "no production exposure monitoring is enabled",
        "raw identifiers not retained",
        "HMAC fingerprints",
        "metadata only",
        "standard checks still use fictional test details",
    ):
        assert phrase.lower() in INDEX.lower(), phrase


def test_script_contract_ids_and_endpoints_preserved():
    for element_id in (
        "session", "session-state", "login", "login-email", "login-code",
        "send-code", "verify-code", "logout", "investigation", "identifiers",
        "add", "submit", "result", "webz-heading", "webz-test", "webz-email",
        "webz-submit", "webz-output", "overview",
    ):
        assert f'id="{element_id}"' in INDEX, element_id
    for endpoint in (
        "/v1/auth/session",
        "/v1/auth/login-challenges",
        "/v1/auth/logout",
        "/v1/investigations",
        "/v1/sources/webz/test",
    ):
        assert endpoint in INDEX, endpoint


def test_footer_and_legal_links_on_all_pages():
    for page in (INDEX, ADMIN, PRIVACY, TERMS, FAQ):
        for href in ("/privacy.html", "/terms.html", "/faq.html"):
            assert f'href="{href}"' in page, href
        assert "Aussie Breach Watch" in page
        assert "Know where your data surfaced" in page
        assert "Made in Australia" in page
        assert "support email to be confirmed" in page.lower()
        assert "© 2026 Aussie Breach Watch" in page


def test_legal_pages_plain_english_and_accurate():
    for page in (PRIVACY, TERMS, FAQ):
        assert "Last updated: 17 December 2026" in page
        assert "/assets/site.css" in page
        assert "fictional" in page.lower()
    for phrase in ("used transiently", "not stored in the profile",
                   "HMAC fingerprints", "metadata only", "four hours", "Brevo",
                   "Australian Privacy Act", "not legal advice", "do not sell"):
        assert phrase.lower() in PRIVACY.lower(), phrase
    for phrase in ("no match", "not</strong> a guarantee", "clear permission",
                   "Australian Consumer Law"):
        assert phrase.lower() in TERMS.lower(), phrase
    for question in ("What is a data breach?", "Is it free?",
                     "Do I need a password?", "Why do you need a code",
                     "What do you store", "Can I check my family?",
                     "How do I stop or delete"):
        assert question in FAQ, question


def test_grandma_friendly_auth_and_targets():
    for phrase in (
        'autocomplete="email"',
        'autocomplete="one-time-code"',
        'inputmode="numeric"',
        'id="code-panel"',
        'id="code-sent-to"',
        'id="resend-code"',
        'id="change-email"',
        'id="login-error"',
        "Spam</strong>, <strong>Junk</strong> or <strong>Promotions",
        "Never share the code",
        "30 minutes idle, up to 8 hours",
        "font: 18px/1.6",
        "min-height: 58px",
        "min-height: 64px",
    ):
        assert phrase in INDEX, phrase
    assert 'value="alice@example.test"' not in INDEX

def test_verified_exposure_dashboard_is_linked_and_uses_private_account_routes():
    assert 'href="/account.html"' in INDEX
    for phrase in (
        "My exposure dashboard",
        "Only email and mobile numbers can be matching identifiers",
        "This is your declaration",
        "individual record was included",
        "/v1/identity-profiles",
        "/v1/identity-verification/",
        "/v1/account-services",
        "/v1/exposure-reports",
        "/v1/exposure-reports/reauth-challenges",
        "fresh verification required",
        "not confirmed",
    ):
        assert phrase.lower() in ACCOUNT.lower(), phrase
    assert "localStorage" not in ACCOUNT
