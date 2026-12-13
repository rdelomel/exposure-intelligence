import asyncio
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import source_controls as sc  # noqa: E402

from test_identity import EMAIL, ensure_logged_in, make_profile, verify  # noqa: E402

SRC_ID = "fake-remote"


def match(i=0):
    return {"exposure_type": "breach", "summary": "Found in a test breach.", "confidence": 95,
            "severity": "medium", "source_reference": f"remote:{i}", "remediation": ["x"],
            "breach_date": "2025-01-01", "data_classes": ["password"]}


class Remote:
    source_id, source_type = SRC_ID, "commercial"
    requires_verified_owner = True
    timeout_s, max_retries = 0.05, 2
    hourly_budget = account_hourly_budget = None

    def __init__(self, mode="ok"):
        self.mode, self.calls, self.n = mode, [], 0

    def derive_query(self, kind, value):
        return "q:" + value[::-1]

    async def search(self, kind, fp, secret, query=None):
        self.calls.append((kind, query))
        self.n += 1
        if self.mode == "slow":
            await asyncio.sleep(1)
        if self.mode == "always_transient" or (self.mode == "transient_then_ok" and self.n < 3):
            raise sc.TransientSourceError()
        if self.mode == "error":
            raise RuntimeError("boom")
        if self.mode == "many":
            return [match(i) for i in range(40)]
        return [match(0)]


@pytest.fixture()
def rig(worker, monkeypatch):
    monkeypatch.setattr(sc, "_sleep", lambda s: asyncio.sleep(0))
    future = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_registry (source_id, display_name, source_type, description,
           permission_status, enabled, supported_identifier_kinds_json, permitted_purposes_json,
           collection_method, permission_basis, terms_url, retention_policy, attribution_template,
           last_reviewed_at, review_due_at, created_at, updated_at)
           VALUES (?, 'Fake Remote', 'commercial', 'test', 'approved', 1, '["email"]',
           '["investigation_matching"]', 'api', 'test licence', 'https://example.test/terms',
           'none', 'Data: Fake Remote', ?, ?, ?, ?)""", (SRC_ID, now, future, now, now))

    def install(adapter):
        monkeypatch.setattr(worker.main, "SOURCE_ADAPTERS", [worker.main.SyntheticFixtureAdapter(), adapter])
        return adapter
    worker.install = install
    return worker


def verify_email(w):
    p = make_profile(w, [{"kind": "email", "value": EMAIL}])
    ok, _ = verify(w, p, p["identifiers"][0], EMAIL)
    assert ok.status_code == 200
    return p


def investigate(w, client=None):
    ensure_logged_in(w)
    r = (client or w.client).post("/v1/investigations", json={"identifiers": [{"kind": "email", "value": EMAIL}]})
    assert r.status_code == 200, r.text
    return r.json()


def runs(w):
    return [dict(r) for r in w.db.conn.execute(
        "SELECT status, error_class FROM source_ingestion_runs WHERE source_id = ? ORDER BY started_at", (SRC_ID,))]


def remote_findings(inv):
    return [f for f in inv["findings"] if f["source_name"] == "Fake Remote"]


# ---- verified-owner gate ---------------------------------------------------------------

def test_unverified_identifier_is_never_sent_to_a_remote_source(rig):
    a = rig.install(Remote())
    inv = investigate(rig)
    assert a.calls == [] and remote_findings(inv) == []
    assert inv["skipped_sources"] == [{"source_name": "Fake Remote", "reason": "owner_not_verified",
                                       "identifier_kind": "email"}]
    assert runs(rig) == [{"status": "skipped", "error_class": "owner_not_verified"}]
    assert len(inv["findings"]) == 1  # synthetic source still ran


def test_grouped_but_unverified_identifier_is_still_blocked(rig):
    a = rig.install(Remote())
    make_profile(rig, [{"kind": "email", "value": EMAIL}])  # in a profile, ownership not proven
    inv = investigate(rig)
    assert a.calls == [] and inv["skipped_sources"][0]["reason"] == "owner_not_verified"


def test_verified_owner_is_queried_with_derived_query_only(rig):
    a = rig.install(Remote())
    verify_email(rig)
    inv = investigate(rig)
    assert a.calls == [("email", "q:" + EMAIL[::-1])]
    assert len(remote_findings(inv)) == 1 and inv["skipped_sources"] == []
    dump = " ".join(str(tuple(r)) for (t,) in rig.db.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        for r in rig.db.conn.execute(f"SELECT * FROM {t}"))
    assert EMAIL not in dump and EMAIL[::-1] not in dump and "q:" not in dump


def test_another_accounts_verification_does_not_unlock_the_source(rig):
    a = rig.install(Remote())
    verify_email(rig)  # alice verifies
    bob = TestClient(rig.main.app, base_url="https://testserver", headers={"Origin": "https://testserver"})
    ch = bob.post("/v1/auth/login-challenges", json={"email": "bob@example.test"}).json()
    assert bob.post(f"/v1/auth/login-challenges/{ch['challenge_id']}/verify",
                    json={"code": ch["development_code"]}).status_code == 200
    inv = investigate(rig, bob)
    assert a.calls == [] and inv["skipped_sources"][0]["reason"] == "owner_not_verified"


def test_expired_profile_no_longer_counts_as_verified(rig):
    a = rig.install(Remote())
    verify_email(rig)
    rig.db.conn.execute("UPDATE identity_profiles SET expires_at = ?",
                        ((datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),))
    investigate(rig)
    assert a.calls == []


# ---- timeout, retry, isolation -------------------------------------------------------------

def test_slow_source_times_out_without_failing_the_investigation(rig):
    rig.install(Remote("slow"))
    verify_email(rig)
    inv = investigate(rig)
    assert remote_findings(inv) == [] and len(inv["findings"]) == 1
    assert runs(rig) == [{"status": "failed", "error_class": "SourceTimeout"}]


def test_transient_errors_are_retried_then_succeed(rig):
    a = rig.install(Remote("transient_then_ok"))
    verify_email(rig)
    inv = investigate(rig)
    assert a.n == 3 and len(remote_findings(inv)) == 1
    assert rig.db.scalar("SELECT consecutive_failures FROM source_circuit WHERE source_id = ?", SRC_ID) == 0


def test_persistent_transient_errors_stop_after_retry_limit(rig):
    a = rig.install(Remote("always_transient"))
    verify_email(rig)
    inv = investigate(rig)
    assert a.n == 3 and remote_findings(inv) == []
    assert runs(rig)[0]["error_class"] == "TransientSourceError"


def test_non_transient_errors_are_not_retried(rig):
    a = rig.install(Remote("error"))
    verify_email(rig)
    investigate(rig)
    assert a.n == 1


def test_total_deadline_bounds_retries():
    async def always_transient():
        await asyncio.sleep(0.03)
        raise sc.TransientSourceError()
    with pytest.raises(sc.SourceTimeout):
        asyncio.run(sc.run_with_controls(always_transient, timeout_s=1, max_retries=1000, total_deadline_s=0.1))


def test_match_count_is_capped(rig):
    rig.install(Remote("many"))
    verify_email(rig)
    inv = investigate(rig)
    assert len(remote_findings(inv)) == sc.MAX_MATCHES_PER_LOOKUP
    assert runs(rig)[0]["status"] == "partial"


def test_bounded_json_parser():
    assert sc.parse_bounded_json('{"a": 1}') == {"a": 1}
    with pytest.raises(sc.SourceResponseTooLarge):
        sc.parse_bounded_json('{"a": "' + "x" * 300_000 + '"}')


# ---- circuit breaker ---------------------------------------------------------------------------

def test_circuit_opens_after_repeated_failures_and_stops_calls(rig):
    a = rig.install(Remote("error"))
    verify_email(rig)
    for _ in range(sc.CIRCUIT_FAILURE_THRESHOLD):
        investigate(rig)
    assert a.n == 3
    inv = investigate(rig)
    assert a.n == 3  # not called: breaker is open
    assert inv["skipped_sources"][0]["reason"] == "circuit_open"
    assert len(inv["findings"]) == 1  # other sources unaffected


def test_half_open_allows_exactly_one_probe_then_recovers(rig):
    a = rig.install(Remote("error"))
    verify_email(rig)
    for _ in range(sc.CIRCUIT_FAILURE_THRESHOLD):
        investigate(rig)
    old = (datetime.now(timezone.utc) - sc.CIRCUIT_COOLDOWN - timedelta(seconds=1)).isoformat()
    rig.db.conn.execute("UPDATE source_circuit SET opened_at = ?", (old,))
    assert asyncio.run(sc.circuit_allows(rig.db, SRC_ID)) is True    # probe slot
    assert asyncio.run(sc.circuit_allows(rig.db, SRC_ID)) is False   # everyone else waits
    a.mode = "ok"
    rig.db.conn.execute("UPDATE source_circuit SET opened_at = ?", (old,))
    inv = investigate(rig)  # the probe succeeds
    assert len(remote_findings(inv)) == 1
    assert rig.db.scalar("SELECT opened_at FROM source_circuit WHERE source_id = ?", SRC_ID) is None
    assert len(remote_findings(investigate(rig))) == 1  # closed again


def test_failed_probe_reopens_the_circuit(rig):
    a = rig.install(Remote("error"))
    verify_email(rig)
    for _ in range(sc.CIRCUIT_FAILURE_THRESHOLD):
        investigate(rig)
    old = (datetime.now(timezone.utc) - sc.CIRCUIT_COOLDOWN - timedelta(seconds=1)).isoformat()
    rig.db.conn.execute("UPDATE source_circuit SET opened_at = ?", (old,))
    investigate(rig)  # probe fails
    assert a.n == 4
    assert investigate(rig)["skipped_sources"][0]["reason"] == "circuit_open"
    assert a.n == 4


# ---- budgets ------------------------------------------------------------------------------------------

def test_global_hourly_budget_is_enforced(rig):
    a = rig.install(Remote())
    a.hourly_budget = 2
    verify_email(rig)
    investigate(rig); investigate(rig)
    inv = investigate(rig)
    assert a.n == 2 and inv["skipped_sources"][0]["reason"] == "budget_exhausted"


def test_account_budget_is_separate_from_global(rig):
    a = rig.install(Remote())
    a.account_hourly_budget = 1
    verify_email(rig)
    investigate(rig)
    assert investigate(rig)["skipped_sources"][0]["reason"] == "budget_exhausted"
    bob = TestClient(rig.main.app, base_url="https://testserver", headers={"Origin": "https://testserver"})
    ch = bob.post("/v1/auth/login-challenges", json={"email": "bob@example.test"}).json()
    bob.post(f"/v1/auth/login-challenges/{ch['challenge_id']}/verify", json={"code": ch["development_code"]})
    # bob is blocked by the ownership gate first, so the budget is not consumed on his behalf
    assert investigate(rig, bob)["skipped_sources"][0]["reason"] == "owner_not_verified"


def test_skipped_sources_consume_no_budget(rig):
    a = rig.install(Remote())
    a.hourly_budget = 1
    for _ in range(3):
        investigate(rig)  # unverified: skipped before budget
    verify_email(rig)
    assert len(remote_findings(investigate(rig))) == 1
