# Migration preflight (destructive migrations)

Run these **read-only** queries against the target D1 database before applying the listed migrations. Nothing here changes data. Do not apply migrations to production without reviewing the result.

| Migration | Effect | Safeguard |
|---|---|---|
| `0045_snapshot_minimisation` | Deletes existing `customer_incident_snapshots` (they held service/organisation names, which the minimisation decision removes). Snapshots are derived history, not source records. | Documented; check count below. |
| `0046_org_signed_claim_codes` | Drops and recreates `org_claim_codes` and `org_claim_redemptions`. | **Refuses to run** if either table has any row (fails closed, nothing dropped). |
| `0049_org_registration_retention` | Adds columns only. Contacts are **not** redacted; the app encrypts them in place (`POST /v1/admin/org-query/contacts/migrate`, or the scheduled sweep once `EI_FIELD_ENCRYPTION_KEY` is set). | Nothing lost. |

```sql
SELECT 'customer_incident_snapshots' AS table_name, COUNT(*) AS rows FROM customer_incident_snapshots
UNION ALL SELECT 'org_claim_codes', COUNT(*) FROM org_claim_codes
UNION ALL SELECT 'org_claim_redemptions', COUNT(*) FROM org_claim_redemptions
UNION ALL SELECT 'org_query_registrations_with_plaintext_contact', COUNT(*) FROM org_query_registrations
   WHERE representative_email NOT IN ('[encrypted]','[removed]');
```

If `org_claim_codes` or `org_claim_redemptions` is non-zero, 0046 will fail. Decide per row: export, or confirm it is test data and delete it deliberately, then re-run. Existing admin-issued codes cannot be migrated because the new design binds codes to organisation-computed tags, not admin-entered identifiers.
