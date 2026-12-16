"""Static checks for the Aussie Breach Watch public UI.

The page is a single static file; these tests guard the brand, the
plain-English identification flow, and the element IDs / API endpoints
the inline script depends on.
"""

from pathlib import Path

PUBLIC = Path(__file__).resolve().parents[1] / "public"
INDEX = (PUBLIC / "index.html").read_text(encoding="utf-8")
ADMIN = (PUBLIC / "admin.html").read_text(encoding="utf-8")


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
        "raw identifiers are never stored",
        "HMAC fingerprints",
        "metadata only",
        "real addresses do not receive a code",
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
