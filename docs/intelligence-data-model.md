# Intelligence repository data model

## Design objective

Store enough structured evidence to match a verified identifier and explain an exposure finding without retaining the exposed value or a copy of the source record.

## Core entities

### Identifier index

- `identifier_id`: random internal identifier.
- `identifier_kind`: email, phone, username or name.
- `identifier_fingerprint`: HMAC-SHA-256 of the normalised identifier using a dedicated secret.
- `fingerprint_key_version`: identifies the HMAC key version used.
- `created_at`, `last_seen_at`.

Uniqueness is (kind, fingerprint, key version). No plaintext identifier is stored. Reversible ciphertext is deferred until a specific requirement and threat assessment justify it.

### Exposure event

One source observation associated with one identifier:
- source registry ID and opaque source reference;
- keyed source-record fingerprint for deduplication;
- breach/source labels and domain where permitted;
- breach date, source publication date, collection time and ingestion time as separate fields;
- source confidence and evidence basis;
- permission assessment reference;
- lifecycle state and retention expiry.

### Exposure data point

One category assertion for an event:
- controlled category code;
- status: true, false or unknown;
- confidence (0–100);
- evidence basis;
- observed timestamp.

A category not returned by a provider is unknown, not false. False is accepted only when the provider explicitly attests absence and the adapter documents that semantic.

### Evidence reference

A minimal pointer to provider evidence:
- source record reference or approved URL;
- evidence integrity hash;
- reference type;
- permission assessment reference;
- recorded timestamp.

No raw page, record body, password, cookie, token, card value or identity-document value is stored.

## Initial controlled categories

Use the existing vocabulary in `risk_interpretation.DATA_CLASSES`:
email_address, password, username, phone_number, full_name, date_of_birth, physical_address, government_id, drivers_licence, passport, medicare_number, tax_file_number, bank_account, payment_card, security_questions, ip_address, employment, family_details, health, session_token and device_info.

Adapters map provider vocabulary to this list. Unknown categories are dropped and counted as a quality metric; they are not persisted as free text.

## Confidence dimensions

Do not collapse these into one score:
- source reliability;
- evidence completeness;
- identifier match confidence;
- relationship confidence;
- category assertion confidence.

A direct exact email match can have high identifier-match confidence while the source itself has low reliability. A provider label of “password” is a category assertion, not the password value.

## Deduplication

Use a stable key derived from source ID, source record fingerprint and identifier ID. Queue deliveries are at-least-once, so ingestion must be idempotent. A repeat observation should update last-seen/collection metadata, not create a duplicate event.

## Data lifecycle

Source permission is rechecked at scheduling and ingestion. A revoked or expired source cannot contribute new events. Existing events are quarantined for a retention/legal review. Expiry jobs delete event, data-point and reference rows consistently and leave only non-identifying aggregate operational counters where permitted.
