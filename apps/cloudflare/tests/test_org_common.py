from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException


def _stamp(minutes_ago):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()


def test_recent_step_up_rejects_stale_missing_and_future(worker):
    import org_common
    org_common.recent_step_up({"reauthenticated_at": _stamp(1)})
    for value in (None, "", "garbage", _stamp(6), _stamp(-5)):
        with pytest.raises(HTTPException) as exc:
            org_common.recent_step_up({"reauthenticated_at": value})
        assert exc.value.status_code == 403


def test_require_admin_rejects_non_allowlisted_and_stale(worker):
    import asyncio
    import org_common
    worker.env.EI_ADMIN_ACCOUNT_IDS = "admin-1"
    run = asyncio.run
    with pytest.raises(HTTPException) as exc:
        run(org_common.require_admin({"account_id": "other", "reauthenticated_at": _stamp(1)}))
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        run(org_common.require_admin({"account_id": "admin-1", "reauthenticated_at": _stamp(30)}))
    assert exc.value.status_code == 403
    ok = run(org_common.require_admin({"account_id": "admin-1", "reauthenticated_at": _stamp(1)}))
    assert ok["account_id"] == "admin-1"


def test_same_origin_rejects_foreign_and_missing_origin(worker):
    from types import SimpleNamespace
    import org_common

    def req(origin, host="testserver", site=""):
        headers = {"host": host, "sec-fetch-site": site}
        if origin:
            headers["origin"] = origin
        return SimpleNamespace(headers=headers, url=SimpleNamespace(scheme="https"))

    org_common.same_origin(req("https://testserver"))
    for bad in (None, "https://evil.example", "http://testserver", "https://testserver/x"):
        with pytest.raises(HTTPException):
            org_common.same_origin(req(bad))
    with pytest.raises(HTTPException):
        org_common.same_origin(req("https://testserver", site="cross-site"))


def test_constant_time_equals_uses_compare_digest(worker, monkeypatch):
    import org_common
    calls = []
    real = org_common.hmac.compare_digest
    monkeypatch.setattr(org_common.hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    assert org_common.constant_time_equals("abc", "abc") is True
    assert org_common.constant_time_equals("abc", "abd") is False
    assert len(calls) == 2


def test_dns_challenge_comparison_is_constant_time(worker):
    import inspect, org_query_api
    source = inspect.getsource(org_query_api.verify_org_query_domain)
    assert "constant_time_equals(" in source
    assert '== row["domain_challenge_digest"]' not in source


def test_org_modules_share_one_auth_implementation(worker):
    import org_common, org_query_api, org_claim_code_api
    for module in (org_query_api, org_claim_code_api):
        assert module.current_session is org_common.current_session
        assert module.require_admin is org_common.require_admin
