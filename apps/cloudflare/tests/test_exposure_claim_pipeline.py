import pytest

from exposure_claim_pipeline import (
    ClaimValidationError, normalise_claim, score_confidence, serialise_claim,
)

BASE = {
    "source_id": "synthetic-ransomware-dls",
    "source_family": "ransomware_dls",
    "source_reference": "notice-2026-001",
    "source_url": "https://intel.example.test/victims/acme?tracking=secret#top",
    "published_at": "2026-12-14T01:30:00+11:00",
    "claimed_incident_date": "2026-12-10",
    "organisation": "Acme Example Pty Ltd",
    "domains": ["WWW.ACME.EXAMPLE", "acme.example"],
    "claimed_actor": "Example Group",
    "assessed_actor": None,
    "data_categories": ["business_information", "contact_information"],
    "claim_status": "new",
    "corroborating_references": ["https://news.example.test/report/123?token=redacted"],
    "summary": "A public post claims an exposure involving Acme Example.",
    "confidence": {
        "source_identity": 20, "provenance": 20, "corroboration": 15,
        "freshness": 8, "specificity": 8,
    },
}


def test_normalises_claim_and_keeps_claimed_actor_separate_from_assessed_actor():
    claim = normalise_claim(BASE)
    assert claim.organisation == "Acme Example Pty Ltd"
    assert claim.domains == ("acme.example", "www.acme.example")
    assert claim.claimed_actor == "Example Group"
    assert claim.assessed_actor is None
    assert claim.confidence_score == 71
    assert claim.confidence_band == "moderate"
    assert len(claim.source_url_fingerprint) == 64
    assert "tracking" not in serialise_claim(claim)


def test_claim_id_is_stable_for_source_reference():
    first = normalise_claim(BASE)
    changed_summary = {**BASE, "summary": "Updated wording"}
    second = normalise_claim(changed_summary)
    assert first.claim_id == second.claim_id


@pytest.mark.parametrize("field,value", [
    ("password", "not-stored"),
    ("raw_html", "<html>private</html>"),
    ("stealer_log", "not-stored"),
    ("page_body", "not-stored"),
])
def test_rejects_raw_or_sensitive_material_fields(field, value):
    with pytest.raises(ClaimValidationError):
        normalise_claim({**BASE, field: value})


def test_rejects_unknown_fields_instead_of_silently_persisting_them():
    with pytest.raises(ClaimValidationError):
        normalise_claim({**BASE, "sample_file_contents": "no"})


def test_rejects_invalid_domain_and_url_in_domain_field():
    with pytest.raises(ClaimValidationError):
        normalise_claim({**BASE, "domains": ["https://acme.example/login"]})


def test_rejects_unknown_data_categories():
    with pytest.raises(ClaimValidationError):
        normalise_claim({**BASE, "data_categories": ["password_dump"]})


def test_requires_timezone_for_publication_timestamp():
    with pytest.raises(ClaimValidationError):
        normalise_claim({**BASE, "published_at": "2026-12-14T01:30:00"})


def test_confidence_score_is_bounded_and_transparent():
    score, band, factors = score_confidence(
        source_identity=30, provenance=25, corroboration=25, freshness=10, specificity=10
    )
    assert score == 100 and band == "high"
    assert sum(factors.values()) == score
    with pytest.raises(ClaimValidationError):
        score_confidence(source_identity=31, provenance=0, corroboration=0, freshness=0, specificity=0)


def test_same_incident_across_sources_has_same_correlation_key():
    one = normalise_claim(BASE)
    two = normalise_claim({
        **BASE, "source_id": "another-source", "source_reference": "post-999",
        "source_url": "https://forum.example.test/post/999",
    })
    assert one.correlation_key == two.correlation_key


def test_assessed_attribution_is_not_inferred_from_claimed_actor():
    claim = normalise_claim(BASE)
    assert claim.claimed_actor == "Example Group"
    assert claim.assessed_actor is None
