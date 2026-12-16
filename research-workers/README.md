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
| Public Telegram | Uses the official Telegram Bot API to receive new `channel_post` updates from approved public channels where the bot has been added as an administrator; matches text transiently and stores only permalink metadata | Does not search historical posts; requires `EI_TELEGRAM_BOT_TOKEN` and bot admin access to each approved public channel |
| Deep web | Fetches the exact approved HTTPS source URL and inspects document title metadata only | No login bypass, crawling beyond the registered URL, or private content |
| Dark web | NAS host bridge claims incident tasks, revalidates the approved Tor target catalogue, and invokes the isolated Tor collector | Requires both separate service tokens, current source/target approval, and the Tor kill switch to be off; never use clearnet fallback |

## Safety properties

- Exact registered source origin only; redirects, URL credentials, query strings and fragments rejected.
- Public DNS answers must be globally routable for clearnet sources.
- Response size and request time bounded; no page body is retained or logged.
- Telegram message bodies, private groups, member lists, attachments and credentials are not collected.
- Evidence remains analyst-reviewable research metadata. This worker never creates exposure claims.
- A queued task is not proof that a source is authorised; the API revalidates permission at result submission.

The worker supports one-shot execution for diagnostics and continuous polling for deployment. The Compose services use continuous polling; they remain separate from the Cloudflare scheduled trigger.

## Container deployment

From the repository root, provide `EI_CONTROL_PLANE_URL` and
`EI_INCIDENT_RESEARCH_TOKEN` in the local shell or an untracked `.env` file, then run:

```bash
docker compose -f research-workers/docker-compose.yml up -d --build
```

This starts separate continuously polling open-web, Telegram and deep-web processes.
The Telegram process requires `EI_TELEGRAM_BOT_TOKEN` and uses the official Bot API
`getUpdates` endpoint for `channel_post` and `edited_channel_post` only. Add the bot as
an administrator to each approved public channel. It sees new channel posts only (not
historical channel archives), matches post text transiently in memory, and stores only
a canonical public permalink plus a generic metadata title. The post text is never
persisted or logged. The Telegram update offset is stored in the dedicated Compose
volume. Private groups, member lists, attachments and credentials are excluded.

Before production use, enforce outbound network policy at the host/firewall or an
egress proxy: allow only the Cloudflare control-plane hostname and currently approved
source origins; block loopback, RFC1918, link-local, multicast, reserved and cloud
metadata ranges. The worker's DNS preflight is a defence-in-depth check, not a
replacement for network-level egress enforcement or DNS pinning. Do not expose any
worker ports. Keep the token in an untracked secret file or deployment secret store.

The dark-web queue bridge is run on the NAS host (not inside the collector container)
with `python research-onion-collector/cloudflare_runner.py --incident-queue`.
See `research-onion-collector/README.md` for the two-token setup and target approval
requirements.
