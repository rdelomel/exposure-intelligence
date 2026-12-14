from exposure_claim_pipeline import ClaimValidationError
from exposure_source_adapters import adapt_ransomlook_post

CONFIDENCE = {
    "source_identity": 25, "provenance": 20, "corroboration": 10,
    "freshness": 8, "specificity": 5,
}
POST = {
    "group_name": "Example Group",
    "post_title": "Example Manufacturing",
    "discovered": "2026-12-14T01:00:00+11:00",
}


def test_ransomlook_adapter_requires_analyst_reviewed_domain_and_maps_metadata_only():
    claim = adapt_ransomlook_post(
        POST, source_id="ransomlook-candidate",
        reviewed_domains=["example.com"],
        reviewer_summary="Publisher claim; organisation/domain association independently reviewed.",
        confidence=CONFIDENCE,
    )
    assert claim["source_family"] == "ransomware_dls"
    assert claim["organisation"] == "Example Manufacturing"
    assert claim["domains"] == ["example.com"]
    assert claim["claimed_actor"] == "Example Group"
    assert claim["source_reference"].startswith("ransomlook:")
    assert len(claim["source_reference"]) == len("ransomlook:") + 64
    assert "response_body" not in claim


def test_ransomlook_adapter_does_not_infer_domains_from_victim_label():
    try:
        adapt_ransomlook_post(
            POST, source_id="ransomlook-candidate", reviewed_domains=[],
            reviewer_summary="Unreviewed.", confidence=CONFIDENCE,
        )
    except ClaimValidationError:
        pass
    else:
        raise AssertionError("Empty reviewed domain list must be rejected")


def test_ransomlook_adapter_rejects_unexpected_or_raw_fields():
    bad = {**POST, "sample_data": "must not be accepted"}
    try:
        adapt_ransomlook_post(
            bad, source_id="ransomlook-candidate", reviewed_domains=["example.com"],
            reviewer_summary="Reviewed.", confidence=CONFIDENCE,
        )
    except ClaimValidationError:
        pass
    else:
        raise AssertionError("Unexpected fields must be rejected")
