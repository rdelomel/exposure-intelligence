# Organisation-signed claim-code issuance (v1)

Synthetic pilot only. Issuance stays disabled for a registration until an administrator
approves it, verifies its domain, registers a signing key and activates claim codes.

## Authentication
Register an Ed25519 public key (raw 32 bytes, base64) through your Exposure Intelligence contact.
Each request carries headers `X-EI-Key-Id`, `X-EI-Timestamp` (ISO 8601 UTC, within 5 minutes),
`X-EI-Nonce` (16-64 chars of `A-Za-z0-9_-`, never reused) and `X-EI-Signature` (base64 Ed25519) over:

    EI-ORG-V1\nPOST\n<path>\n<timestamp>\n<nonce>\n<sha256 hex of raw body>

Any authentication failure returns the same 401.

## Endpoints
- `POST /v1/org/claim-codes/binding-key` (body `{}`): returns the tag key for your registration and incident.
- `POST /v1/org/claim-codes`: `{request_id, recipient_binding: {kind, tag}, categories?, confirmed_classes?, notification_reference?}`.
  `tag = hex(HMAC-SHA256(binding_key, "<kind>:<normalised identifier>"))`; email is trimmed and lowercased,
  phone is `+` and E.164 digits (AU `04…` becomes `+614…`). Never send the raw identifier.
  Returns a single-use code (30 days). Include it in your own notification to the recipient.
  `request_id` must be unique per registration (409 on reuse). Limit 50 codes per hour.

## Redemption
The recipient signs in, re-verifies, then enters the code and their own email or phone. The identifier must be
verified on their account and match your tag. Failures return one response and use up one of five attempts on the code.

## Stating what was involved
`categories` are broad (e.g. `contact_information`) and are never treated as specific data. If you want the
person's guidance to reflect specific information, state it explicitly in `confirmed_classes`, from:
email_address, phone_number, full_name, date_of_birth, physical_address, password, username,
security_questions, government_id, drivers_licence, passport, medicare_number, tax_file_number,
bank_account, payment_card, employment, family_details, health. Only list classes you have confirmed for
that recipient. Without `confirmed_classes` the person sees general guidance only. The same field is allowed
in `org_query` answers (affected only).
