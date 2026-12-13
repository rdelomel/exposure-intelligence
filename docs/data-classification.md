# Data classification

| Class | Examples | Handling |
|---|---|---|
| Public | Public education content, generic remediation advice | May be served publicly |
| Account | Account ID, subscription state, preferences | Access controlled; minimise and protect |
| Sensitive identifier | Email, phone, username, name | Normalise transiently; use keyed fingerprints; avoid logs |
| Exposure evidence | Source match, breach context, timestamps, confidence | Highly restricted; minimise, audit access, apply source-specific retention |
| Authentication material | Session token, verification code, HMAC secret | Never log; store only token/code digests where applicable; secrets belong in managed secret storage |
| Prohibited secret material | Passwords, session cookies, access tokens, authentication secrets from third-party datasets | Do not collect, store, display or log |

## Identity and matching

- A person is not an email address, phone number, username or name.
- A profile is a user-asserted grouping, not a confirmed natural-person identity.
- Email/phone challenge success demonstrates control of that channel at a point in time; it does not prove that two channels belong to the same person.
- Usernames and names are weak identifiers. Do not treat a common-name match as confirmation.
- Person-level relationships must have their own attributable evidence and review process. User assertions, evidence-supported links, inferred links and verified links must remain distinguishable.
- Inferred links must never silently become confirmed.
- Match confidence, relationship confidence and risk severity are separate fields and separate user-facing concepts.

## Evidence minimisation

Store only the minimum evidence needed to explain a finding, subject to source permissions. Do not retain raw stolen records, credential values, authentication material or whole source datasets. Record source provenance, discovery date and any known breach date separately.

## Development boundary

The current Cloudflare MVP uses synthetic fixtures only. Do not enter real personal identifiers until production-readiness gates have been completed.
