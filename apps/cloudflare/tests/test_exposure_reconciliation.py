import pytest
from exposure_reconciliation import reconcile_claims, _pair_assessment


def claim(cid, source, **overrides):
    value = {"claim_id": cid, "source_id": source, "organisation": "Example Pty Ltd",
             "domains": ["example.com"], "claimed_incident_date": "2026-12-01",
             "claimed_actor": "Actor A", "data_categories": ["business_information"],
             "claim_status": "new"}
    value.update(overrides)
    return value


def test_independent_sources_reconcile_and_preserve_both_observations():
    result = reconcile_claims([claim("a", "source-a"), claim("b", "source-b")])
    cluster = result["clusters"][0]
    assert result["cluster_count"] == 1
    assert cluster["observation_count"] == 2
    assert cluster["independent_source_count"] == 2
    assert cluster["corroborated"] is True
    assert {item["claim_id"] for item in cluster["observations"]} == {"a", "b"}


def test_same_source_reposts_do_not_count_as_independent_corroboration():
    cluster = reconcile_claims([claim("a", "same"), claim("b", "same")])["clusters"][0]
    assert cluster["observation_count"] == 2
    assert cluster["independent_source_count"] == 1
    assert cluster["corroborated"] is False


def test_unrelated_domains_never_merge_even_with_other_matching_fields():
    result = reconcile_claims([claim("a", "a", domains=["one.example"]),
                               claim("b", "b", domains=["two.example"])])
    assert result["cluster_count"] == 2


def test_date_actor_and_category_conflicts_are_preserved():
    result = reconcile_claims([claim("a", "a"), claim("b", "b",
        claimed_incident_date="2026-12-08", claimed_actor="Actor B",
        data_categories=["contact_information"])])
    assert result["cluster_count"] == 1
    assert {item["field"] for item in result["clusters"][0]["conflicts"]} == {
        "claimed_incident_date", "claimed_actor", "data_categories"}


def test_reconciliation_is_not_a_truth_determination():
    cluster = reconcile_claims([claim("a", "a"), claim("b", "b")])["clusters"][0]
    assert cluster["corroborated"] is True
    assert "verified" not in cluster


def test_distinct_organisation_aliases_can_correlate_by_domain():
    result = reconcile_claims([claim("a", "a", organisation="Example Limited"),
                               claim("b", "b", organisation="Example Group")])
    assert result["cluster_count"] == 1
    assert result["clusters"][0]["conflicts"][0]["field"] == "organisation"


def test_reconciliation_is_deterministic():
    claims = [claim("a", "a"), claim("b", "b")]
    first = reconcile_claims(claims)
    second = reconcile_claims(list(reversed(claims)))
    assert [c["cluster_id"] for c in first["clusters"]] == [c["cluster_id"] for c in second["clusters"]]


def test_invalid_input_and_threshold_fail_closed():
    with pytest.raises(ValueError):
        reconcile_claims([{"source_id": "x"}])
    with pytest.raises(ValueError):
        reconcile_claims([], threshold=20)


def test_pair_assessment_requires_shared_domain():
    result = _pair_assessment(claim("a", "a"), claim("b", "b", domains=["other.example"]))
    assert result["matched"] is False
    assert result["score"] == 0


def test_syndicated_publishers_share_one_independent_corroboration_group():
    cluster = reconcile_claims([
        claim("a", "publisher-a", independence_group="publisher-network-x"),
        claim("b", "publisher-b", independence_group="publisher-network-x"),
    ])["clusters"][0]
    assert cluster["observation_count"] == 2
    assert cluster["independent_source_count"] == 1
    assert cluster["independent_publisher_count"] == 1
    assert cluster["independence_groups"] == ["publisher-network-x"]
    assert cluster["corroborated"] is False


def test_unreviewed_sources_fall_back_to_distinct_source_ids():
    cluster = reconcile_claims([
        claim("a", "publisher-a"),
        claim("b", "publisher-b"),
    ])["clusters"][0]
    assert cluster["independent_source_count"] == 2
    assert cluster["corroborated"] is True


def test_distinct_reviewed_publisher_groups_count_as_independent():
    cluster = reconcile_claims([
        claim("a", "publisher-a", independence_group="publisher-network-a"),
        claim("b", "publisher-b", independence_group="publisher-network-b"),
    ])["clusters"][0]
    assert cluster["independent_publisher_count"] == 2
    assert cluster["corroborated"] is True
