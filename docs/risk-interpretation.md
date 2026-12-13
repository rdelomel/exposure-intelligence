# Risk interpretation engine

Turns matched findings into what the data means for the person and what to do about it. It is the product layer above any source: a licensed feed, HIBP or the synthetic fixture all produce the same input.

Code: `apps/cloudflare/src/risk_interpretation.py` (pure functions, unit-tested). Output is returned as `interpretation` on `POST /v1/investigations` and `GET /v1/investigations/{id}`. It is computed on read from stored findings, so it adds no new stored personal data and expires with the investigation (four hours).

## Input contract

Adapters may return an optional `data_classes` list in a match: *classes* of data a source says were exposed (for example `password`, `phone_number`), never the data. Values outside the controlled vocabulary (`DATA_CLASSES`) are dropped. Adapters map provider labels onto this vocabulary. Stored in `findings.data_classes_json` (migration 0014).

## Rules

| Risk | Triggers on (combined across sources) | Severity |
|---|---|---|
| device_or_session_compromise | `session_token` or `device_info` | critical |
| identity_fraud_kit | `full_name` + `date_of_birth` + `physical_address` | high, critical with a government ID class |
| government_id_exposed | any government ID class | high |
| sim_swap_takeover | `phone_number` + `date_of_birth` + (`email_address` or `full_name`) | high |
| password_reuse_likely | `password` in 2+ distinct sources | high |
| password_exposed | `password` in one source | medium, high if the breach is within 365 days |
| financial_details_exposed | `payment_card` or `bank_account` | high |
| targeted_scam | address + (family or employment), or phone + email + name | medium |
| sensitive_health_data | `health` | medium |

Each action carries a priority (1 now, 2 within 7 days, 3 when you can), steps, official Australian links, and the risk ids that triggered it. Duplicates merge to the highest priority. Output order is deterministic.

## Trust boundaries

- No AI in the decision path. Rules are explicit and tested, including mutation checks.
- Findings below 70% confidence are listed as `possible` and never create a risk or action.
- An unknown breach date is never treated as recent.
- Findings from synthetic sources are labelled `synthetic` in every risk and action.
- Risks describe what an attacker could do, not proof that anything happened. Wording says so.

## Maintenance

- Guidance text, steps and links are reviewed content, stamped `GUIDANCE_REVIEWED`. Review at least every six months and whenever an agency changes a process. Links are kept at domain level to avoid dead deep links. Credit-ban length and agency steps should be confirmed by a person before launch.
- Adding a rule means adding it to `_risks`, an action in `_actions`, and tests including a case where it must not trigger.

## Deployment note

`risk_interpretation.py` is a second module next to `main.py`. Cloudflare Python Workers should bundle sibling modules, but this has not been confirmed in a real deploy. If the first build fails with an import error, that is the cause: fold the module into `main.py`.
