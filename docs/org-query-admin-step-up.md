# Organisation-query administrator step-up

All `/v1/admin/org-query/registrations` routes require an administrator account and a fresh session-bound verification timestamp no older than five minutes.

This applies to registration creation, DNS verification, approval/rejection, and registration listing. A missing, malformed, future-dated, or expired timestamp is rejected with HTTP 403 and `Fresh verification required`.

The check is deliberately enforced in the shared `require_admin` dependency so new organisation-query admin routes inherit the same requirement when they use that dependency. Existing organisation-claim-code admin routes already enforce the same five-minute rule.

This is an additional control to the authenticated session and same-origin protection; it does not approve a source, activate organisation matching, or enable any live organisation check.
