"""Customer-facing wording rules (Australian Consumer Law caution, plan Task 7)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BANNED = ("probably affected", "your data was found", "dark web", "darkweb", "you are safe", "you're safe", "incident report")
CUSTOMER_PAGES = ["index.html", "account.html", "faq.html", "privacy.html", "terms.html"]
CUSTOMER_SOURCES = [
    "account_exposure_api.py", "claim_interpretation.py", "org_confirmation.py", "org_claim_code_api.py",
    "org_query_check_api.py", "customer_incident_history_api.py", "risk_interpretation.py",
]


def _text(path: Path) -> str:
    return re.sub(r"\s+", " ", path.read_text(encoding="utf-8")).lower()


def test_customer_pages_contain_no_banned_phrases():
    for name in CUSTOMER_PAGES:
        text = _text(ROOT / "public" / name)
        assert not [p for p in BANNED if p in text], name


def test_customer_facing_api_strings_contain_no_banned_phrases():
    for name in CUSTOMER_SOURCES:
        text = _text(ROOT / "src" / name)
        assert not [p for p in BANNED if p in text], name


def test_privacy_and_terms_describe_organisation_statements_and_retention():
    privacy = _text(ROOT / "public" / "privacy.html")
    terms = _text(ROOT / "public" / "terms.html")
    for needle in ("pseudonymous", "12 months", "not proof that you are unaffected", "you first see who will be contacted"):
        assert needle in privacy, needle
    assert "the organisation reports that your record was included." in privacy
    assert "not a guarantee that you are unaffected" in terms


def test_t3_statement_is_identical_everywhere_it_is_shown():
    from_sources = [
        (ROOT / "src" / name).read_text(encoding="utf-8")
        for name in ("org_confirmation.py", "org_claim_code_api.py", "org_query_check_api.py")
    ]
    assert all("The organisation reports that your record was included." in text for text in from_sources)
