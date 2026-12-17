from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]


def _read(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def test_public_copy_distinguishes_ephemeral_results_from_retained_history():
    faq = _read("apps/cloudflare/public/faq.html")
    privacy = _read("apps/cloudflare/public/privacy.html")
    terms = _read("apps/cloudflare/public/terms.html")
    readme = _read("README.md")

    for content in (faq, privacy, terms):
        assert "four hours" in content
        assert "up to 90 days" in content

    assert "Customer incident re-check snapshots" in privacy
    assert "Customer fix-list items" in privacy
    assert "customer incident re-check history and fix-list items" in faq.lower()
    assert "customer incident re-check history and fix-list items" in terms.lower()

    assert "four-hour expiry for ephemeral investigations and identity profiles" not in readme
    assert "identity profiles are retained for up to 365 days" in readme
    assert "customer incident re-check snapshots and fix-list items are retained for up to 90 days" in readme


def test_public_advice_does_not_treat_a_service_match_as_proof_of_credential_exposure():
    faq = _read("apps/cloudflare/public/faq.html")

    assert "A service match is not proof that your individual record was included." in faq
    assert (
        "If the organisation confirms that account credentials were affected, "
        "change the password for that service"
    ) in faq
    assert "Change the password for the affected account first" not in faq


def test_public_privacy_copy_describes_transient_identifiers_and_hmac_profiles():
    privacy = _read("apps/cloudflare/public/privacy.html")
    homepage = _read("apps/cloudflare/public/index.html")

    assert "used transiently for verification and matching" in privacy
    assert "Identity profiles retain keyed HMAC fingerprints" in privacy
    assert "Raw identifiers not retained" in homepage
    assert "Raw identifiers never stored" not in homepage


def test_readme_describes_current_development_and_email_delivery_status():
    readme = _read("README.md")

    assert "Customer-facing exposure checks remain on synthetic fixtures" in readme
    assert "production incident monitoring is not enabled" in readme
    assert "Email-code sign-in uses the configured Brevo delivery integration" in readme
    assert "SMS verification is not enabled" in readme
