# Next feature: accounts, sessions and object-level authorisation

## Why this is next
Everything built so far is guarded only by Cloudflare Access plus unguessable UUIDs.
Any holder of a profile or investigation ID can read or change it. Real identifiers
(or real sources) must not be connected until this exists. It is also the prerequisite
for monitoring, family consent and paid tiers.

## Scope (one PR per step, each independently testable)
1. **Passwordless login. (Implemented in `feature/auth-sessions`; routes are not yet gated.)** Email one-time code -> session. Reuses the challenge engine
   (HMAC digest, 10 min expiry, atomic attempt counter, single use). Session = random
   256-bit token, stored hashed (HMAC) in D1, HttpOnly + Secure + SameSite=Strict cookie,
   idle and absolute expiry, revocable.
2. **Ownership.** `identity_profiles.account_id` (and investigations). Every profile,
   relationship, challenge and investigation route resolves the session and checks
   `account_id`. Return 404, not 403, for other people's objects.
3. **Real delivery provider. (Implemented.)** `DeliveryProvider` interface with
   `DevDeliveryProvider` (synthetic fixtures, codes exposed in API when
   `ENVIRONMENT=development`) and fail-closed `NullDeliveryProvider`. Select via
   `DELIVERY_PROVIDER`. Real email/SMS adapters are not wired until APP 8 is reviewed.
4. **Abuse controls. (Implemented.)** D1-backed fixed-window rate limits keyed on
   HMAC(IP) and HMAC(account_id / fingerprint) for login, ownership challenges,
   profiles and investigations. Login over-limit returns the same decoy shape.
5. **Audit log. (Implemented.)** Append-only `audit_events` (login, logout, profile /
   investigation create, ownership verified, rate-limit hits). No identifiers or codes;
   30-day retention via cron.
6. **Tests first.** Cross-account access matrix: for each route, account B gets 404 on
   account A's objects. Session fixation, expiry and revocation cases.

## Out of scope here
Real breach sources, ads, billing, monitoring.

## Parallel track (not code): decisions needed before real data
- **Data residency / APP 8.** Traces showed colo HKG. D1 location hint and Worker
  placement need setting (Oceania) and the email/SMS provider's region confirmed.
- **Observability.** Persistent logs and traces at 100% sampling contradict the
  four-hour promise once real data flows. Drop sampling and add log scrubbing before
  go-live; no identifier or code may appear in a log line (none do today).
- **Source licensing and legal advice** before any real feed. Licensed or consented
  feeds only.
- **Entity and insurance.** Separate Pty Ltd, cyber and PI cover, before real users.
- **Streaming matcher** belongs in a container service, not a Worker (CPU/memory
  limits). Design after auth lands.
