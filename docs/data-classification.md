# Data classification

| Class | Examples | Handling |
|---|---|---|
| Public | Public education content, generic remediation advice | May be served publicly |
| Account | Account ID, subscription state, preferences | Access controlled; minimise and protect |
| Sensitive identifier | Email, phone, username, name | Verify where appropriate; encrypt in transit/at rest; avoid logs |
| Exposure evidence | Source match, breach context, timestamps, confidence | Highly restricted; minimise, audit access, apply retention |
| Prohibited secret material | Passwords, session cookies, access tokens, authentication secrets | Do not collect, store, display or log |

## Identity and matching

- A person is not an email address. Store identifiers and their relationship to an account separately.
- Email and phone identifiers should be verified before detailed investigation or persistent monitoring.
- Names and usernames are weak identifiers. Do not treat a common-name match as confirmation.
- Record relationships as verified, evidence-supported or inferred. Inferred links must never silently become confirmed.
- Match confidence and risk severity are separate fields and separate user-facing concepts.

## Evidence minimisation

Store only the minimum evidence needed to explain a finding, subject to source permissions. Do not retain raw stolen records, credential values or whole source datasets. Record source provenance, discovery date and any known breach date separately.
