"""Deterministic, explainable reconciliation for metadata-only exposure claims.

This module correlates observations; it does not determine whether an incident is true.
It never fetches sources or consumes raw leaked material.
"""
from __future__ import annotations

from collections import defaultdict
from hashlib import sha256
import json
import re
from typing import Any

STOPWORDS = {"the", "limited", "ltd", "pty", "proprietary", "inc", "corp", "corporation", "company", "co"}
MATCH_THRESHOLD = 50


def _normalise_name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    words = re.findall(r"[a-z0-9]+", value.casefold())
    return " ".join(word for word in words if word not in STOPWORDS)


def _values(claim: dict, key: str) -> set[str]:
    value = claim.get(key, [])
    if isinstance(value, (list, tuple, set)):
        return {str(item).casefold() for item in value if isinstance(item, str) and item.strip()}
    return set()


def _pair_assessment(left: dict, right: dict) -> dict:
    """Score evidence overlap using fixed rules; shared domain is mandatory."""
    left_domains, right_domains = _values(left, "domains"), _values(right, "domains")
    shared_domains = sorted(left_domains & right_domains)
    if not shared_domains:
        return {"score": 0, "matched": False, "reasons": [], "conflicts": []}

    score = 45
    reasons = ["shared_domain"]
    left_org, right_org = _normalise_name(left.get("organisation")), _normalise_name(right.get("organisation"))
    if left_org and right_org and left_org == right_org:
        score += 20
        reasons.append("organisation_name_match")

    left_date, right_date = left.get("claimed_incident_date"), right.get("claimed_incident_date")
    conflicts_date = bool(left_date and right_date and str(left_date)[:10] != str(right_date)[:10])
    if left_date and right_date and not conflicts_date:
        score += 15
        reasons.append("incident_date_match")

    left_actor = str(left.get("claimed_actor") or "").strip().casefold()
    right_actor = str(right.get("claimed_actor") or "").strip().casefold()
    if left_actor and right_actor and left_actor == right_actor:
        score += 10
        reasons.append("claimed_actor_match")

    left_categories, right_categories = _values(left, "data_categories"), _values(right, "data_categories")
    if left_categories & right_categories:
        score += 10
        reasons.append("data_category_overlap")

    conflicts = []
    if conflicts_date:
        conflicts.append({"field": "claimed_incident_date", "values": sorted({str(left_date), str(right_date)})})
    if left_actor and right_actor and left_actor != right_actor:
        conflicts.append({"field": "claimed_actor", "values": sorted({left_actor, right_actor})})
    if left_org and right_org and left_org != right_org:
        conflicts.append({"field": "organisation", "values": sorted({str(left.get("organisation")), str(right.get("organisation"))})})
    if left_categories and right_categories and not (left_categories & right_categories):
        conflicts.append({"field": "data_categories", "values": [sorted(left_categories), sorted(right_categories)]})

    return {"score": min(score, 100), "matched": score >= MATCH_THRESHOLD,
            "reasons": reasons, "conflicts": conflicts, "shared_domains": shared_domains}


def reconcile_claims(claims: list[dict], threshold: int = MATCH_THRESHOLD) -> dict:
    """Group likely related observations while preserving all source claims.

    Independent corroboration uses a reviewed independence_group when supplied;
    otherwise it conservatively falls back to source_id. Same-publisher syndication
    therefore remains one corroborating publisher after an administrator reviews it.
    Same-source repeats remain observations but cannot corroborate themselves.
    """
    if not isinstance(claims, list) or len(claims) > 1000:
        raise ValueError("claims must be a list of at most 1000 observations")
    if type(threshold) is not int or not 45 <= threshold <= 100:
        raise ValueError("threshold must be an integer between 45 and 100")
    for claim in claims:
        if not isinstance(claim, dict) or not claim.get("claim_id") or not claim.get("source_id"):
            raise ValueError("each observation requires claim_id and source_id")

    parent = list(range(len(claims)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    pair_evidence = []
    for i in range(len(claims)):
        for j in range(i + 1, len(claims)):
            assessment = _pair_assessment(claims[i], claims[j])
            assessment.update({"left_claim_id": claims[i]["claim_id"],
                               "right_claim_id": claims[j]["claim_id"]})
            pair_evidence.append(assessment)
            if assessment["score"] >= threshold and assessment["matched"]:
                union(i, j)

    groups: dict[int, list[int]] = defaultdict(list)
    for index in range(len(claims)):
        groups[find(index)].append(index)

    clusters = []
    for indexes in groups.values():
        members = [claims[i] for i in indexes]
        ids = sorted(str(item["claim_id"]) for item in members)
        sources = sorted({str(item["source_id"]) for item in members})
        publisher_groups = sorted({
            str(item.get("independence_group") or item["source_id"]) for item in members
        })
        relevant_pairs = [pair for pair in pair_evidence
                          if pair["left_claim_id"] in ids and pair["right_claim_id"] in ids
                          and pair["score"] >= threshold and pair["matched"]]
        conflicts_by_field: dict[str, set[str]] = defaultdict(set)
        for pair in pair_evidence:
            if pair["left_claim_id"] in ids and pair["right_claim_id"] in ids:
                for conflict in pair["conflicts"]:
                    conflicts_by_field[conflict["field"]].update(
                        json.dumps(value, sort_keys=True) if isinstance(value, list) else str(value)
                        for value in conflict["values"]
                    )
        cluster_id = sha256("|".join(ids).encode()).hexdigest()
        clusters.append({
            "cluster_id": cluster_id,
            "observation_ids": ids,
            "observation_count": len(members),
            "independent_source_count": len(publisher_groups),
            "independent_publisher_count": len(publisher_groups),
            "independence_groups": publisher_groups,
            "source_ids": sources,
            "corroborated": len(publisher_groups) >= 2,
            "pair_match_count": len(relevant_pairs),
            "match_reasons": sorted({reason for pair in relevant_pairs for reason in pair["reasons"]}),
            "conflicts": [{"field": field, "values": sorted(values)}
                          for field, values in sorted(conflicts_by_field.items())],
            "claim_statuses": sorted({str(item.get("claim_status", "unknown")) for item in members}),
            "observations": members,
        })

    clusters.sort(key=lambda item: (-item["independent_source_count"], -item["observation_count"], item["cluster_id"]))
    return {"schema_version": 1, "method": "deterministic_domain_anchored_pairwise_v1",
            "threshold": threshold, "observation_count": len(claims),
            "cluster_count": len(clusters), "clusters": clusters, "pair_assessments": pair_evidence}
