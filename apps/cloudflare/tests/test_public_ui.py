"""Static checks for the public landing page and customer dashboard."""
from pathlib import Path

PUBLIC = Path(__file__).resolve().parents[1] / "public"
INDEX = (PUBLIC / "index.html").read_text(encoding="utf-8")
ACCOUNT = (PUBLIC / "account.html").read_text(encoding="utf-8")
ADMIN = (PUBLIC / "admin.html").read_text(encoding="utf-8")
PRIVACY = (PUBLIC / "privacy.html").read_text(encoding="utf-8")
TERMS = (PUBLIC / "terms.html").read_text(encoding="utf-8")
FAQ = (PUBLIC / "faq.html").read_text(encoding="utf-8")


def test_brand_and_single_account_entry_point():
    assert "Aussie Breach Watch" in INDEX
    assert "/assets/aussie-data-watch-logo.svg" in INDEX
    assert 'href="/account.html">Sign in or create your account' in INDEX
    assert "webz-test" not in INDEX
    assert "/v1/investigations" not in INDEX
    assert "development build" not in INDEX.lower()
    assert "test fixture" not in INDEX.lower()


def test_landing_page_keeps_accurate_service_limitations():
    assert "approved sources currently available" in INDEX
    assert "does not prove that your individual record was included" in INDEX


def test_account_owns_authentication_identity_and_report_access():
    for phrase in (
        "Sign in securely",
        "Your verified identifiers",
        "Services you use",
        "Your incident matches",
        "report-access-status",
        "four hours",
        "/v1/identity-profiles",
        "/v1/identity-verification/",
        "/v1/exposure-reports",
        "/v1/fix-list",
    ):
        assert phrase.lower() in ACCOUNT.lower(), phrase
    for removed in ("reauth-panel", "reauth-send", "reauth-verify", "five minutes", "Development code"):
        assert removed.lower() not in ACCOUNT.lower(), removed


def test_ownership_verification_and_report_access_share_one_challenge():
    source = (PUBLIC.parent / "src" / "main.py").read_text(encoding="utf-8")
    assert "REPORT_REAUTH_VALIDITY = timedelta(hours=4)" in source
    assert "UPDATE sessions SET reauthenticated_at = ?" in source
    assert '"report_access_authorised"' in source


def test_footer_and_legal_links_remain_available():
    for page in (INDEX, ADMIN, PRIVACY, TERMS, FAQ):
        for href in ("/privacy.html", "/terms.html", "/faq.html"):
            assert f'href="{href}"' in page
        assert "Aussie Breach Watch" in page
        assert "© 2026 Aussie Breach Watch" in page


def test_admin_source_governance_exposes_publisher_independence_review():
    assert "function independenceMarkup(s)" in ADMIN
    assert "data-independence" in ADMIN
    assert "/v1/admin/sources/" in ADMIN
    assert "independence_group:group" in ADMIN
    assert "independence_reviewed_at" in ADMIN
    assert "This changes corroboration grouping only" in ADMIN


def test_admin_source_intelligence_returns_independence_review_metadata():
    source = (PUBLIC.parent / "src" / "main.py").read_text(encoding="utf-8")
    assert source.count("independence_group,") >= 2
    assert source.count("independence_reviewed_at") >= 2
    assert source.count("independence_reviewed_by") >= 2


def test_admin_source_cards_show_poll_health_and_review_gate_status():
    assert "function pollStatusMarkup(s)" in ADMIN
    assert "function governanceStatus(s)" in ADMIN
    assert "Last successful poll" in ADMIN
    assert "Consecutive failures" in ADMIN
    assert "Review required · polling blocked" in ADMIN
    assert "Enabled · review current" in ADMIN
