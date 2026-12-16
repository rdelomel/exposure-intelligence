# Incident research channel workers

This directory contains the external worker runtime for the Cloudflare incident-research
queue. Workers are intentionally separate from the public API and must be run in an
isolated environment with outbound access limited to approved source origins.

## Queue contract

Each worker uses:
- `GET /internal/v1/incident-investigations/tasks?channel=<channel>&status=queued`
- `POST /internal/v1/incident-investigations/tasks/<task_id>/claim`
- `POST /internal/v1/incident-investigations/tasks/<task_id>/results`

Set `EI_CONTROL_PLANE_URL`, `EI_INCIDENT_RESEARCH_TOKEN` (32+ characters),
`EI_RESEARCH_CHANNEL`, and `EI_RESEARCH_WORKER_ID`. Never commit tokens or put
them in logs. Run `python incident_worker.py --once` from this directory.

## Current adapter coverage

| Channel | Current behaviour | Important limitation |
|---|---|---|
| Open web | Fetches approved RSS/Atom feeds; matches item titles; submits same-origin metadata | Feed must be approved and activated for `incident_research` |
| Public Telegram | Checks the public `t.me/s/<handle>` preview endpoint; does not read message bodies | No incident observations are emitted until a separately approved provider supplies post-level metadata |
| Deep web | Fetches the exact approved HTTPS source URL and inspects document title metadata only | No login bypass, crawling beyond the registered URL, or private content |
| Dark web | Uses the isolated Tor collector in `research-onion-collector`; this worker does not route dark-web traffic | Requires its own task-to-target scope integration; never use clearnet fallback |

## Safety properties

- Exact registered source origin only; redirects, URL credentials, query strings and fragments rejected.
- Public DNS answers must be globally routable for clearnet sources.
- Response size and request time bounded; no page body is retained or logged.
- Telegram message bodies, private groups, member lists, attachments and credentials are not collected.
- Evidence remains analyst-reviewable research metadata. This worker never creates exposure claims.
- A queued task is not proof that a source is authorised; the API revalidates permission at result submission.

The runner is a one-shot process. Schedule it using a supervisor or container scheduler;
do not assume it runs continuously merely because the API has a scheduled trigger.
