import asyncio
from datetime import datetime, timedelta, timezone

from conftest import ROOT  # noqa: F401

EMAIL = "alice@example.test"


def start(w, email=EMAIL):
    r = w.client.post("/v1/auth/login-challenges", json={"email": email})
    assert r.status_code == 200, r.text
    return r.json()


def login(w, email=EMAIL):
    c = start(w, email)
    r = w.client.post(f"/v1/auth/login-challenges/{c['challenge_id']}/verify", json={"code": c["development_code"]})
    assert r.status_code == 200, r.text
    return r


def past(minutes):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


def test_login_creates_account_and_secure_cookie(worker):
    r = login(worker)
    cookie = r.headers["set-cookie"].lower()
    assert "__host-ei_session=" in cookie
    for flag in ("httponly", "secure", "samesite=strict", "path=/"):
        assert flag in cookie
    assert "domain" not in cookie
    me = worker.client.get("/v1/auth/session")
    assert me.status_code == 200 and me.json()["account_id"] == r.json()["account_id"]


def test_same_email_logs_into_same_account(worker):
    a = login(worker).json()["account_id"]
    worker.client.cookies.clear()
    assert login(worker, "ALICE@example.test ").json()["account_id"] == a
    assert worker.db.scalar("SELECT COUNT(*) FROM accounts") == 1


def test_nothing_sensitive_is_stored_raw(worker):
    r = login(worker)
    token = worker.client.cookies.get("__Host-ei_session")
    dump = " ".join(str(tuple(row)) for t in ("accounts", "auth_challenges", "sessions")
                    for row in worker.db.conn.execute(f"SELECT * FROM {t}"))
    assert EMAIL not in dump and token not in dump


def test_unauthenticated_and_forged_cookies_rejected(worker):
    assert worker.client.get("/v1/auth/session").status_code == 401
    worker.client.cookies.set("__Host-ei_session", "forged-token")
    assert worker.client.get("/v1/auth/session").status_code == 401


def test_start_response_does_not_reveal_eligibility_or_limits(worker):
    real = start(worker)
    other = start(worker, "someone@gmail.com")  # not deliverable: decoy
    # delivery_provider and development_code only appear on successful synthetic delivery
    assert set(real) - {"development_code", "delivery_provider"} == set(other)
    assert "development_code" not in other and "delivery_provider" not in other
    # decoy challenge id cannot be verified
    r = worker.client.post(f"/v1/auth/login-challenges/{other['challenge_id']}/verify", json={"code": "123456"})
    assert r.status_code == 400
    # rate limit: 4th request in an hour is a silent decoy with the same shape
    start(worker); start(worker)
    limited = start(worker)
    assert "development_code" not in limited and set(limited) == set(other)
    assert worker.db.scalar("SELECT COUNT(*) FROM auth_challenges") == 3


def test_wrong_codes_lock_and_errors_are_uniform(worker):
    c = start(worker)
    wrong = "111111" if c["development_code"] != "111111" else "222222"
    url = f"/v1/auth/login-challenges/{c['challenge_id']}/verify"
    assert [worker.client.post(url, json={"code": wrong}).status_code for _ in range(5)] == [400] * 5
    ok = worker.client.post(url, json={"code": c["development_code"]})
    assert ok.status_code == 400 and ok.json() == {"detail": "Incorrect or expired code"}
    assert worker.client.get("/v1/auth/session").status_code == 401


def test_code_single_use_and_new_code_supersedes(worker):
    first = start(worker)
    second = start(worker)
    r = worker.client.post(f"/v1/auth/login-challenges/{first['challenge_id']}/verify",
                           json={"code": first["development_code"]})
    assert r.status_code == 400
    url = f"/v1/auth/login-challenges/{second['challenge_id']}/verify"
    assert worker.client.post(url, json={"code": second["development_code"]}).status_code == 200
    assert worker.client.post(url, json={"code": second["development_code"]}).status_code == 400


def test_expired_code_rejected(worker):
    c = start(worker)
    worker.db.conn.execute("UPDATE auth_challenges SET expires_at = ?", (past(1),))
    r = worker.client.post(f"/v1/auth/login-challenges/{c['challenge_id']}/verify", json={"code": c["development_code"]})
    assert r.status_code == 400


def test_session_idle_and_absolute_expiry(worker):
    login(worker)
    worker.db.conn.execute("UPDATE sessions SET idle_expires_at = ?", (past(1),))
    assert worker.client.get("/v1/auth/session").status_code == 401
    worker.client.cookies.clear()
    login(worker)
    worker.db.conn.execute("UPDATE sessions SET absolute_expires_at = ?", (past(1),))
    assert worker.client.get("/v1/auth/session").status_code == 401


def test_activity_extends_idle_but_never_past_absolute(worker):
    login(worker)
    soon = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    worker.db.conn.execute("UPDATE sessions SET absolute_expires_at = ?", (soon,))
    assert worker.client.get("/v1/auth/session").status_code == 200
    idle = worker.db.scalar("SELECT idle_expires_at FROM sessions")
    assert idle <= soon


def test_logout_revokes_server_side(worker):
    login(worker)
    assert worker.client.post("/v1/auth/logout").status_code == 200
    assert worker.client.get("/v1/auth/session").status_code == 401


def test_disabled_account_cannot_log_in_or_use_session(worker):
    login(worker)
    worker.db.conn.execute("UPDATE accounts SET status = 'disabled'")
    assert worker.client.get("/v1/auth/session").status_code == 401
    c = start(worker)
    r = worker.client.post(f"/v1/auth/login-challenges/{c['challenge_id']}/verify", json={"code": c["development_code"]})
    assert r.status_code == 400


def test_cross_origin_post_refused(worker):
    r = worker.client.post("/v1/auth/login-challenges", json={"email": EMAIL},
                           headers={"origin": "https://evil.example"})
    assert r.status_code == 403
    r = worker.client.post("/v1/auth/login-challenges", json={"email": EMAIL},
                           headers={"origin": "https://testserver"})
    assert r.status_code == 200


def test_no_dev_code_outside_development(worker):
    worker.env.ENVIRONMENT = "production"
    r = start(worker)
    assert "development_code" not in r
    assert worker.db.scalar("SELECT COUNT(*) FROM auth_challenges") == 0


def test_sweep_removes_expired_sessions_but_keeps_rate_limit_window(worker):
    login(worker)
    worker.db.conn.execute("UPDATE sessions SET absolute_expires_at = ?", (past(1),))
    asyncio.run(worker.main.expire_results(worker.db))
    assert worker.db.scalar("SELECT COUNT(*) FROM sessions") == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM auth_challenges") == 1  # <1h old: still counts
    worker.db.conn.execute("UPDATE auth_challenges SET created_at = ?", (past(90),))
    asyncio.run(worker.main.expire_results(worker.db))
    assert worker.db.scalar("SELECT COUNT(*) FROM auth_challenges") == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM accounts") == 1


# ---- step 3: delivery provider ---------------------------------------------------------

def test_dev_provider_exposes_code_for_test_addresses(worker):
    c = start(worker, "alice@example.test")
    assert "development_code" in c
    assert c.get("delivery_provider") == "dev"


def test_dev_provider_refuses_real_addresses_with_uniform_response(worker):
    real = start(worker, "person@gmail.com")
    assert "development_code" not in real
    # same shape as a rate-limited decoy: no code, generic message
    assert "challenge_id" in real and "expires_at" in real


def test_null_provider_when_not_development(worker):
    worker.env.ENVIRONMENT = "production"
    worker.env.DELIVERY_PROVIDER = "dev"  # flag alone must not enable delivery
    c = start(worker, "alice@example.test")
    assert "development_code" not in c
    del worker.env.ENVIRONMENT


# ---- steps 4–5: rate limits and audit --------------------------------------------------

def test_login_ip_rate_limit_returns_decoy(worker):
    # Exhaust IP budget (20/hour). Each successful .test delivery also consumes IP budget.
    for i in range(20):
        start(worker, f"user{i}@example.test")
    decoy = start(worker, "last@example.test")
    assert "development_code" not in decoy
    assert "challenge_id" in decoy


def test_login_success_writes_audit_event(worker):
    login(worker)
    row = worker.db.conn.execute(
        "SELECT event_type, account_id, detail FROM audit_events WHERE event_type = 'login_success'"
    ).fetchone()
    assert row is not None
    assert row["detail"] == "passwordless"
    assert row["account_id"]


def test_rate_limit_upsert_never_exceeds_limit_under_parallel_calls(worker):
    async def exercise():
        import asyncio
        key = "parallel-test-bucket"
        results = await asyncio.gather(*[
            worker.main.consume_rate_limit(worker.db, key, 5) for _ in range(40)
        ])
        return results
    accepted = asyncio.run(exercise())
    assert sum(accepted) == 5
    assert worker.db.scalar(
        "SELECT count FROM rate_limit_buckets WHERE bucket_key = ?",
        "parallel-test-bucket",
    ) == 5


def test_rate_limit_resets_expired_window_atomically(worker):
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    worker.db.conn.execute(
        "INSERT INTO rate_limit_buckets (bucket_key, window_start, count) VALUES (?, ?, ?)",
        ("expired-bucket", old, 99),
    )
    assert asyncio.run(worker.main.consume_rate_limit(worker.db, "expired-bucket", 3))
    row = worker.db.conn.execute(
        "SELECT count, window_start FROM rate_limit_buckets WHERE bucket_key = ?",
        ("expired-bucket",),
    ).fetchone()
    assert row["count"] == 1
    assert row["window_start"] > old

def test_brevo_provider_sends_transactional_code_without_exposing_it(worker, monkeypatch):
    import asyncio
    from types import SimpleNamespace

    worker.env.ENVIRONMENT = "production"
    worker.env.DELIVERY_PROVIDER = "brevo"
    worker.env.BREVO_API_KEY = "test-brevo-api-key"
    worker.env.BREVO_SENDER_EMAIL = "security@example.com"
    calls = []
    async def fake_fetch(url, **kwargs):
        calls.append((url, kwargs))
        return SimpleNamespace(status=201)
    monkeypatch.setattr(worker.main, "fetch", fake_fetch)
    provider = worker.main.get_delivery_provider()
    assert provider.can_deliver("email", "alice@example.com")
    result = asyncio.run(provider.send_code("email", "alice@example.com", "123456", "login"))
    assert result == {"provider": "brevo", "channel": "email", "expose_code": False}
    assert calls[0][0] == "https://api.brevo.com/v3/smtp/email"
    assert calls[0][1]["headers"]["api-key"] == "test-brevo-api-key"
    assert "123456" in calls[0][1]["body"]

def test_brevo_provider_fails_closed_without_credentials(worker):
    worker.env.ENVIRONMENT = "production"
    worker.env.DELIVERY_PROVIDER = "brevo"
    provider = worker.main.get_delivery_provider()
    assert not provider.can_deliver("email", "alice@example.com")


def test_brevo_provider_logs_only_safe_http_failure_diagnostic(worker, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from fastapi import HTTPException

    worker.env.ENVIRONMENT = "production"
    worker.env.DELIVERY_PROVIDER = "brevo"
    worker.env.BREVO_API_KEY = "test-brevo-api-key"
    worker.env.BREVO_SENDER_EMAIL = "security@example.com"
    diagnostics = []
    monkeypatch.setattr(
        worker.main,
        "_delivery_diagnostic",
        lambda event, **details: diagnostics.append((event, details)),
    )

    async def rejected_fetch(url, **kwargs):
        return SimpleNamespace(status=401)

    monkeypatch.setattr(worker.main, "fetch", rejected_fetch)
    provider = worker.main.get_delivery_provider()
    try:
        asyncio.run(provider.send_code("email", "alice@example.com", "123456", "login"))
        assert False, "Expected Brevo rejection to fail closed"
    except HTTPException as exc:
        assert exc.status_code == 503
        assert exc.detail == "Verification email could not be delivered"

    assert diagnostics == [("brevo_http_rejection", {"http_status": 401})]
    assert "alice@example.com" not in repr(diagnostics)
    assert "123456" not in repr(diagnostics)
    assert "test-brevo-api-key" not in repr(diagnostics)


def test_brevo_provider_logs_exception_type_without_exception_message(worker, monkeypatch):
    import asyncio
    from fastapi import HTTPException

    worker.env.ENVIRONMENT = "production"
    worker.env.DELIVERY_PROVIDER = "brevo"
    worker.env.BREVO_API_KEY = "test-brevo-api-key"
    worker.env.BREVO_SENDER_EMAIL = "security@example.com"
    diagnostics = []
    monkeypatch.setattr(
        worker.main,
        "_delivery_diagnostic",
        lambda event, **details: diagnostics.append((event, details)),
    )

    async def failed_fetch(url, **kwargs):
        raise RuntimeError("sensitive transport details must not be logged")

    monkeypatch.setattr(worker.main, "fetch", failed_fetch)
    provider = worker.main.get_delivery_provider()
    try:
        asyncio.run(provider.send_code("email", "alice@example.com", "123456", "login"))
        assert False, "Expected fetch exception to fail closed"
    except HTTPException as exc:
        assert exc.status_code == 503
        assert exc.detail == "Verification email could not be delivered"

    assert diagnostics == [("brevo_request_exception", {"exception_type": "RuntimeError"})]
    assert "sensitive transport details" not in repr(diagnostics)
    assert "alice@example.com" not in repr(diagnostics)
    assert "123456" not in repr(diagnostics)
