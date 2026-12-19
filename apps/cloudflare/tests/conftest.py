"""Local harness: runs the Worker's FastAPI app against sqlite instead of Cloudflare D1.

The `workers` module only exists inside the Cloudflare runtime, so it is stubbed here.
FakeD1 mirrors the D1 calls the app uses: prepare().bind().first()/all()/run(), batch().
"""
import sqlite3
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]
MIGRATIONS = sorted((ROOT / "apps/cloudflare/migrations").glob("*.sql"))
SRC = ROOT / "apps/cloudflare/src"
sys.path.insert(0, str(SRC))


class _Result:
    def __init__(self, rows):
        self.results = rows


class _Statement:
    def __init__(self, conn, sql):
        self.conn, self.sql, self.params = conn, sql, ()

    def bind(self, *params):
        self.params = params
        return self

    def _rows(self):
        cur = self.conn.execute(self.sql, self.params)
        rows = [dict(r) for r in cur.fetchall()]
        return rows

    async def first(self):
        rows = self._rows()
        return rows[0] if rows else None

    async def all(self):
        return _Result(self._rows())

    async def run(self):
        self._rows()


class FakeD1:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        for path in MIGRATIONS:
            self.conn.executescript(path.read_text())

    def prepare(self, sql):
        return _Statement(self.conn, sql)

    async def batch(self, statements):
        # D1 batches are transactional: all succeed or none apply.
        self.conn.execute("BEGIN")
        try:
            for st in statements:
                st._rows()
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def scalar(self, sql, *params):
        row = self.conn.execute(sql, params).fetchone()
        return row[0] if row else None


@pytest.fixture()
def worker(monkeypatch):
    env = SimpleNamespace(
        DB=FakeD1(),
        IDENTIFIER_HMAC_KEY="test-secret-test-secret-test-secret-00",
        EI_FIELD_ENCRYPTION_KEY="field-key-field-key-field-key-field-key-00",
        ENVIRONMENT="development",
        ENABLE_DEV_VERIFICATION_CODES="true",
        ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS="true",
    )
    stub = types.ModuleType("workers")
    stub.env = env
    async def _unconfigured_fetch(*args, **kwargs):
        raise RuntimeError("Worker fetch is not configured in the local test harness")
    stub.fetch = _unconfigured_fetch
    stub.asgi = SimpleNamespace(entrypoint=lambda app: type("ASGIEntrypoint", (), {}))
    monkeypatch.setitem(sys.modules, "workers", stub)
    monkeypatch.syspath_prepend(str(SRC))
    sys.modules.pop("tor_research_api", None)
    sys.modules.pop("exposure_claim_api", None)
    sys.modules.pop("source_discovery_api", None)
    sys.modules.pop("exposure_review_api", None)
    sys.modules.pop("exposure_source_health_api", None)
    sys.modules.pop("source_discovery_campaign_api", None)
    sys.modules.pop("public_advisory_api", None)
    sys.modules.pop("source_governance_api", None)
    sys.modules.pop("incident_source_assessment", None)
    sys.modules.pop("public_breach_report_api", None)
    sys.modules.pop("incident_investigation_api", None)
    sys.modules.pop("account_exposure_api", None)
    sys.modules.pop("identity_index_api", None)
    sys.modules.pop("identity_ingestion_gate_api", None)
    sys.modules.pop("org_common", None)
    sys.modules.pop("field_encryption", None)
    sys.modules.pop("org_signed_requests", None)
    sys.modules.pop("org_query_api", None)
    sys.modules.pop("org_query_client", None)
    sys.modules.pop("org_query_check_api", None)
    sys.modules.pop("org_claim_code_api", None)
    sys.modules.pop("customer_incident_history_api", None)
    sys.modules.pop("public_breach_report_poller", None)
    sys.modules.pop("exposure_review_api", None)
    sys.modules.pop("exposure_source_health_api", None)
    sys.modules.pop("source_discovery_api", None)
    sys.modules.pop("source_discovery_campaign_api", None)
    sys.modules.pop("main", None)
    sys.modules.pop("incident_source_assessment", None)
    import main  # noqa: WPS433

    from fastapi.testclient import TestClient

    client = TestClient(main.app, base_url="https://testserver", headers={"Origin": "https://testserver"})
    yield SimpleNamespace(client=client, env=env, db=env.DB, main=main)
    sys.modules.pop("main", None)
    sys.modules.pop("tor_research_api", None)
    sys.modules.pop("exposure_claim_api", None)
