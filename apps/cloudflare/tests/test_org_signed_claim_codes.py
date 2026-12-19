

def test_migration_0046_refuses_to_drop_tables_that_hold_rows_and_runs_when_empty():
    import sqlite3, pathlib
    migrations = sorted((pathlib.Path(__file__).resolve().parents[1] / "migrations").glob("*.sql"))
    target = "0046_org_signed_claim_codes.sql"
    before = [m for m in migrations if m.name < target]
    def build():
        db = sqlite3.connect(":memory:")
        for m in before:
            db.executescript(m.read_text())
        return db
    db = build()
    db.execute("PRAGMA foreign_keys=OFF")
    db.execute("PRAGMA ignore_check_constraints=ON")
    db.execute(
        """INSERT INTO org_query_registrations
           (registration_id,organisation_name,domain,incident_id,endpoint_url,representative_name,representative_email,
            authority_statement,domain_challenge_digest,domain_challenge_expires_at,approval_status,enabled,created_at,updated_at)
           VALUES ('r','o','o.example.com',?, 'https://o.example.com/x','n','e','a',?,'2030-01-01','approved',0,'2026-01-01','2026-01-01')""",
        ("d" * 64, "e" * 64))
    cols = [r[1] for r in db.execute("PRAGMA table_info(org_claim_codes)")]
    assert "binding_tag_digest" not in cols
    info = list(db.execute("PRAGMA table_info(org_claim_codes)"))
    values = {r[1]: ("r" if r[1] == "registration_id" else 0 if "INT" in (r[2] or "").upper() else "x" * 64) for r in info}
    db.execute("INSERT INTO org_claim_codes (%s) VALUES (%s)" % (",".join(values), ",".join("?" * len(values))), tuple(values.values()))
    db.execute("PRAGMA ignore_check_constraints=OFF")
    import pytest
    with pytest.raises(sqlite3.IntegrityError):
        db.executescript(((pathlib.Path(__file__).resolve().parents[1] / "migrations") / target).read_text())
    assert db.execute("SELECT COUNT(*) FROM org_claim_codes").fetchone()[0] == 1  # nothing dropped
    empty = build()
    empty.executescript(((pathlib.Path(__file__).resolve().parents[1] / "migrations") / target).read_text())
    assert "binding_tag_digest" in [r[1] for r in empty.execute("PRAGMA table_info(org_claim_codes)")]
