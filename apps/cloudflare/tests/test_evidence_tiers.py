from exposure_claim_pipeline import DATA_CATEGORIES
from risk_interpretation import DATA_CLASSES
from claim_interpretation import evidence_tier


def test_claim_and_specific_vocabularies_do_not_overlap():
    assert DATA_CATEGORIES.isdisjoint(DATA_CLASSES)


def test_unknown_only_report_is_t1():
    assert evidence_tier({"data_categories": ["unknown"]}) == "T1"


def test_known_categories_report_is_t2():
    assert evidence_tier({"data_categories": ["contact_information"]}) == "T2"


def test_no_categories_defaults_to_t1():
    assert evidence_tier({"data_categories": []}) == "T1"
