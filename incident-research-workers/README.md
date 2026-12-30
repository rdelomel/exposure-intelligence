# Incident research workers

This directory contains the three external Docker workers required by the incident queue.
They are independent consumers of the Cloudflare task API; deploying the Cloudflare Worker
does not start them.

## Channels and collection boundaries

- open-web-worker: reads RSS/Atom or JSON metadata from registered HTTPS origins; matches titles only.
- telegram-worker: receives new channel_post updates through the official Telegram Bot API; no history/backfill.
- deep-web-worker: reads metadata from registered, unauthenticated HTTPS RSS/Atom or JSON endpoints.
- NAS Tor runner: existing isolated dark-web collector consumes dark_web tasks; see research-onion-collector/README.md.

The three Docker services share one worker image but run with separate channel identities.
They submit bounded metadata only. They do not submit article or Telegram message bodies,
attachments, credentials, session tokens, leaked records or arbitrary linked-host content.
Telegram message text is inspected transiently for term matching and is not persisted or
submitted; the submitted evidence title is a neutral label.

A task is not proof of exposure. Results remain incident research observations and do not
create exposure claims. Sources are revalidated by the Cloudflare API when tasks are listed
and again when evidence is submitted.

## Ransomware aggregator adapter

The open-web worker includes a narrowly scoped Ransomware.live v2 recent-victims
adapter for `https://api.ransomware.live/v2/recentvictims`. It reads only the
victim label, claimed group, country and discovery timestamp. It does not follow
victim websites or consume descriptions, screenshots, press links, infostealer
counts, ransom notes, IOCs, files or leak-site pages.

Each returned record is represented as an **unverified ransomware claim** with
low initial confidence, a stable metadata-derived reference and the aggregator
API as provenance. The API's discovery timestamp is not treated as the incident
date. Matching an incident task is not proof of compromise and cannot create a
personal exposure claim.

The candidate source definition is in `source-catalogue.toml`. It is pending
and disabled: public unauthenticated access does not establish commercial reuse
permission. An administrator must assess terms, attribution, retention and
jurisdiction, register the source, and separately activate it before tasks can
collect it.

Ransomwatch's original `joshhighet/ransomwatch` project is archived and its
published posts dataset is historical (last known collection date 2025-06-17).
It is listed as a historical reference only, not a live alert feed. Do not use
its old dataset as evidence of current ransomware activity.

## MISP community feed adapter

The open-web worker supports a restricted MISP `manifest.json` metadata adapter
for the published CIRCL and Botvrij.eu OSINT feeds. It reads event UUID, event
info/title, publisher name, event date and feed timestamp from the manifest only.
It does **not** fetch event JSON files, attributes, objects, indicator values,
personal data or attachments.

MISP event dates are not treated as dates of a real-world incident. Each event
is submitted as a low-confidence, unverified OSINT claim with its event UUID as
a stable reference. This is useful for matching and triage, not proof of an
organisation compromise or an individual's exposure.

Both feed candidates are pending and disabled in `source-catalogue.toml`.
Their public listing does not itself settle commercial reuse, attribution or
retention rights. Review those terms and separately approve/activate each source
before any collection. MISP feeds are published event snapshots; this adapter
reads only the manifest and deliberately does not synchronise full event data.

## AlienVault OTX pulse metadata adapter

The open-web worker has an optional adapter for the OTX subscribed-pulses endpoint:
`https://otx.alienvault.com/api/v1/pulses/subscribed`. OTX requires a free account
API key supplied through the runtime-only `OTX_API_KEY` environment variable.
The key is sent only in the `X-OTX-API-KEY` HTTPS request header and is never
placed in a URL, source record, log or repository file.

The adapter reads only pulse ID, pulse name, publisher username and modified
timestamp. It does not read pulse descriptions, indicator values, malware
samples or attachments. Results are labelled unverified threat-intelligence
metadata, use low confidence, and are not proof of an incident or personal
exposure. The catalogue entry is pending and disabled until terms, attribution,
commercial use and retention are reviewed and an administrator separately
approves and activates the source.

To enable the adapter at runtime after approval, set `OTX_API_KEY` in the
trusted worker host's secret environment. Do not paste it into chat or commit
it to a tracked `.env` file. If it is absent, an OTX task fails closed with
`otx_api_key_not_configured`; other public feed adapters continue to work.

## Prerequisites

1. Deploy the merged Cloudflare application and apply migrations 0034 and 0035.
2. Configure Worker secret EI_INCIDENT_RESEARCH_TOKEN with a random value of at least
   32 characters. Set the identical value in the external worker environment.
3. Set Worker variable EI_INCIDENT_RESEARCH_ENABLED=true only after deployment and queue readiness.
4. Separately approve and activate each source for incident_research.
5. For Telegram, create a bot with BotFather, store its token only in the NAS/worker secret
   store, add it as administrator to each approved public channel, and enable channel posts.
   The bot receives new posts only; it does not backfill historical channel archives.

Do not commit secrets to the repository, a tracked .env file, or chat.

## Start the three Docker workers

From the repository root on the NAS or another trusted Docker host:

    read -rsp "Incident research token: " EI_INCIDENT_RESEARCH_TOKEN
    echo
    export EI_INCIDENT_RESEARCH_TOKEN
    export EI_CONTROL_PLANE_URL="https://exposure-intelligence.rdelomel.workers.dev"
    # Optional, only if an OTX source is separately approved and activated:
    read -rsp "OTX API key (optional): " OTX_API_KEY
    echo
    export OTX_API_KEY
    read -rsp "Telegram bot token: " TELEGRAM_BOT_TOKEN
    echo
    export TELEGRAM_BOT_TOKEN
    docker compose -f incident-research-workers/docker-compose.yml up -d --build
    docker compose -f incident-research-workers/docker-compose.yml ps
    docker compose -f incident-research-workers/docker-compose.yml logs --tail=100
    unset EI_INCIDENT_RESEARCH_TOKEN TELEGRAM_BOT_TOKEN OTX_API_KEY

To run only one service, append its Compose service name, e.g. up -d --build open-web-worker.
Keep the environment variables available to Compose when containers are recreated.

## Remote adapter runtime limits

Every incident task has a 90-second wall-clock budget and a maximum of 25
outbound requests (including retries). Each individual request is capped at
10 seconds while a task is active, and response bodies are limited to 1 MB.
The worker processes no more than 20 registered sources and submits no more
than 20 metadata observations per task.

Only idempotent GET requests retry, and only for transient network failures,
HTTP 429, or selected 5xx responses. Retries are capped at two with bounded
backoff and jitter. Authentication, permission, validation, not-found and
redirect failures are not retried. Control-plane POST operations are never
retried, avoiding duplicate task claims or result submissions after an
ambiguous network failure.

These are worker-process safeguards, not a distributed circuit breaker or
account/global financial budget. A process restart resets its in-memory task
counters. The source approval and purpose checks in the control plane remain
mandatory; these limits do not approve or activate any source.

## D1 source breaker and global quotas

The control plane reserves approved source slots when a worker claims an incident
research task. Each source has a D1-backed circuit breaker: three consecutive
failed tasks open the circuit for 60 seconds, after which one task may acquire
the 120-second half-open probe lease. A successful task closes the circuit;
a failed probe reopens it. A task receives only the source IDs it successfully
reserved, and the worker filters its source list before outbound requests.

Global per-source task-start quotas are 100 per hour and 2,000 per UTC day.
These quotas are independent of the worker's per-task 90-second/25-request
limits. Quota rows are coarse operational counters and are pruned after two
days. They are not per-customer budgets: incident research is triggered by
public reporting and does not carry a customer account or personal identifier.

The verified-owner gate and per-account quotas from the retired PR #8 proposal
belong to customer identifier lookup flows, not this public incident-research
queue. They must not be added here by inventing an account association.

## Operational checks

- All three containers should remain running and log only their channel and worker ID.
- A worker polls only its own queue, claims a task lease, and posts a bounded result.
- HTTP redirects are rejected. Open/deep-web items must remain on the exact registered host.
- Deep-web supports public JSON and RSS/Atom endpoints only; it does not attempt authenticated portals.
- The Telegram state volume stores only the Bot API update offset, not messages.
- Failed tasks report static error codes, not response bodies or credentials.

## Synthetic end-to-end test

Do not use a real publisher or real incident for the first run. Create a dedicated synthetic
source with a controlled HTTPS feed endpoint, approve and enable it for incident_research,
and use a fictional incident title present in that feed. For Telegram, use a test public
channel and post a synthetic message after the bot is administrator. For deep web, use a
controlled public JSON/RSS endpoint. Confirm the task moves from queued to completed, a
minimised observation appears, and exposure-claim count remains zero.

The repository-owned NAS onion fixture remains the dark-web synthetic test. Run it through
research-onion-collector/cloudflare_runner.py --incident-queue only after its separate Tor
kill switch and target checks pass.

## Deployment boundary

This implementation creates worker services and runbooks. It does not configure Cloudflare
secrets, enable source approvals, create a Telegram bot, add it to channels, deploy containers
to your NAS, or start Tor. Those require operator credentials, approvals and deployment access.

## GitHub Security Advisory Database

The open-web worker supports the public GitHub global advisories endpoint:
`https://api.github.com/advisories`. It requests reviewed advisories only,
using GitHub's documented public REST API. No GitHub token is required for
public advisories.

The adapter extracts only GHSA ID, optional CVE ID, short advisory summary,
severity and publication timestamp. It does not retain the detailed description,
affected version ranges, vulnerable functions, external references, exploit
code or attachments. Each record links to the canonical public GitHub advisory
page and is classified as low-confidence vulnerability-disclosure metadata,
not evidence of an organisation breach or personal exposure.

This is vulnerability disclosure monitoring, not a feed of private repository
incidents or unpublished security reports. The source remains pending and
disabled until API terms, attribution, retention and commercial reuse are
reviewed and an administrator separately approves and activates it.

## CISA Known Exploited Vulnerabilities (KEV) catalogue

The open-web worker supports the official CISA KEV JSON catalogue at:
`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
No API key is required. The adapter reads only the CVE identifier, vendor/project,
product, vulnerability name, date added, due date and the catalogue's
known-ransomware-campaign-use flag.

It does not retain the catalogue's short descriptions, required actions, notes,
exploit code, indicators or attachments. Records are low-confidence,
unverified vulnerability-context observations; catalogue inclusion does not
mean that a specific organisation is vulnerable or compromised, and it is not
evidence of personal exposure. The source remains pending and disabled until
terms, attribution, retention and commercial reuse are reviewed and an
administrator separately approves and activates it.

## OSV.dev vulnerability identifier correlation

The open-web worker supports OSV.dev's public `GET /v1/vulns/{id}` endpoint.
It performs lookups only when the incident task already contains an explicit
CVE or GHSA identifier, with a maximum of five unique identifiers per task.
It does not infer package names, scan repositories, query package versions,
or download source code.

The adapter retains only the OSV record ID, the explicitly matched identifier,
publication/modification dates and withdrawn status. It excludes summaries,
details, package names, affected versions, commit ranges, references, severity
vectors, credits and attachments. Records are unverified vulnerability context,
not proof that a target uses an affected dependency or has been compromised.

OSV aggregates upstream vulnerability databases whose licences can vary by
source. The catalogue entry remains pending and disabled until the record's
upstream provenance/licence, attribution, retention and commercial reuse are
reviewed and an administrator separately approves and activates it.

## Explicit public GitHub repository release monitoring

The open-web worker can monitor release metadata for an individually registered
public GitHub repository using the endpoint:

`https://api.github.com/repos/OWNER/REPOSITORY/releases`

Register one repository endpoint at a time through the incident-research source
governance workflow. The source must be reviewed and separately approved and
activated for `incident_research`. This is not an organisation-wide scan and
does not discover or enumerate repositories.

The adapter requests at most 50 release records and retains only the repository
owner/name, release name (bounded), tag, publisher login and publication time.
Draft releases are ignored. Release notes, source code, assets, download URLs,
commit diffs, issues, discussions, secrets and credentials are not read or
retained. It uses the GitHub API's public unauthenticated access; rate limits
may apply. The source remains subject to GitHub terms, attribution and
commercial-reuse review.

These are repository activity signals, not proof of a security incident,
vulnerability, compromise or personal exposure. A release matching incident
search terms is only an unverified research observation. This adapter does
not perform secret scanning; any future secret-detection capability must be a
separate, explicitly authorised design with immediate redaction and no
credential or secret-snippet retention.

## Owner-authorised GitHub secret-scanning alert metadata

The open-web worker can query the GitHub Secret Scanning alerts endpoint for
one explicitly registered repository:
`https://api.github.com/repos/OWNER/REPOSITORY/secret-scanning/alerts`.

This uses GitHub's existing secret-scanning detections; it does **not** scan
repository contents, clone code, search commit history or attempt to discover
credentials. The repository owner must explicitly authorise the monitoring
purpose and provide a GitHub token with read-only `security_events` access.
Store that token only as the worker-host runtime secret `GITHUB_SECURITY_TOKEN`.
The worker sends it only to `api.github.com` for this exact endpoint.

The adapter reads only alert number, repository identity, secret type/display
name, alert state, validity and timestamps. It never follows `locations_url`,
reads file paths or line numbers, or retains secret values, credential material,
code, diffs, raw API payloads or resolution comments. Only open alerts are
requested, with a maximum of 100 records per response. A GitHub alert is a
security signal requiring owner review; validity can be unknown and the alert
is not proof that a credential remains active or was abused.

The catalogue entry is pending and disabled. Approval and activation are
separate, per-repository actions. The source owner must review GitHub terms,
retention, attribution and commercial-use conditions before activation.

Configure the token on the trusted worker host (never in chat or a tracked
`.env` file):

    read -rsp "GitHub security-events read token: " GITHUB_SECURITY_TOKEN
    echo
    export GITHUB_SECURITY_TOKEN



## Public GitHub Gist discovery (metadata-only)

The open-web worker supports the documented public Gist listing endpoint:
`https://api.github.com/gists/public`. It requests at most 100 public Gist
metadata records per incident task. The adapter uses the Gist identifier,
public Gist URL and update timestamp to create a low-confidence discovery
signal. Description and file-name metadata may be compared transiently with
the incident search terms, but neither is included in the submitted observation,
logs or persistent state.

The adapter does not request individual Gist endpoints, raw file URLs, clone
URLs or file contents. It does not download, archive, parse or scan credential
material. It does not search private Gists or bypass access controls. Gist
metadata matching is only a lead: it is not proof that a secret exists, that a
credential is valid, or that any individual is exposed.

The source candidate `github-public-gists` is pending and disabled in
`source-catalogue.toml`. Before use, an administrator must review GitHub's
API terms, acceptable use, attribution, privacy, retention and commercial
reuse, then separately register, approve and activate the source for
`incident_research`. Public API availability is not itself commercial-use
permission.

A later secret-detection stage would be a separate design requiring explicit
source/purpose approval, transient scanning in a trusted worker, immediate
redaction and strict tests proving that no secret value or snippet reaches
logs, the control plane, D1 or user-facing reports.


## Redacted-only secret detection core (offline utility)

`secret_scanner.py` is a standalone, in-memory pattern detector intended for
future explicitly authorised public-source scanning. It has no network,
filesystem, logging or persistence code. It accepts text supplied by a caller
and returns only a detector category and 1-based line number. It never returns
a matched value, surrounding text, filename, URL or content snippet.

The initial detector set covers selected AWS access-key identifiers, GitHub
tokens, Slack tokens, Google API keys, Stripe live secret keys, private-key
PEM headers and credential-like assignments. It is intentionally not a
complete secret scanner and can produce false positives or miss formats.
Placeholders are excluded. Input is bounded to 1 MB, pathological long lines
are skipped, and output is capped at 100 findings.

This utility is not connected to any live source, Gist fetch, repository scan,
queue submission or database. Do not wire it to a collector until the source
and purpose have been separately approved and the integration proves that
source content is discarded immediately and only redacted findings leave the
scanner process. Never log scanner input, exception text containing input,
matched values or snippets. The returned line number is a triage locator,
not permission to fetch or retain surrounding source.

## Source-specific targeted deep-web queries

Registered public HTTPS JSON and RSS/Atom sources can optionally define a
`query_profile` in their source record. This makes a deep-web source a targeted
monitor rather than a generic feed poll: the profile selects one provider query
parameter (`q`, `query`, `search`, `term` or `keywords`), up to eight short
source-approved phrases, and an `OR` (default) or `AND` operator.

Example source metadata (illustrative only; not a real source or approval):

    {
      "source_id": "approved-public-forum-search",
      "source_url": "https://forum.example/public/search.json",
      "query_profile": {
        "parameter": "q",
        "operator": "AND",
        "terms": ["Australian organisation", "ransomware notice"]
      }
    }

The worker URL-encodes the query, preserves the registered HTTPS host and path,
and rejects email addresses, phone-like strings, oversized phrases, unsupported
parameters and invalid operators. The query profile is source-owned and must be
reviewed with the source; it is not generated from a customer's identity or
verified identifiers. A source without a query profile continues to use its
registered feed URL unchanged. Query profiles are applied only to the generic
deep-web JSON/RSS adapter, not to provider-specific API adapters.

The returned feed entries still pass through the existing same-origin URL
validation and task-level incident-term matching. Only bounded title, source
URL and publication metadata are submitted; response bodies and arbitrary
record fields are discarded. This capability does not discover forums, bypass
login walls, crawl private communities, or activate a source. A public endpoint
must be registered, reviewed and separately approved before a worker can query it.


## Public Discourse incident-forum adapter

The open-web and deep-web workers support public, unauthenticated Discourse
topic metadata endpoints at a registered host's `/latest.json` or
`/search.json`. This is a reusable adapter for public incident and security
forums that expose the standard Discourse API. A deep-web source can use the
bounded source-owned query profile described above to submit its reviewed
search terms to `/search.json`.

The adapter reads only topic ID, slug, title and a publication timestamp. It
does not inspect topic posts, excerpts, replies, usernames, attachments or
linked destinations. Topic titles are matched transiently against the incident
query and emitted as low-confidence, unverified claims; they are not proof of
an incident or personal exposure. The exact registered HTTPS origin is
preserved when constructing topic links. A forum must be separately assessed,
approved and activated before it can receive collection tasks.


### Public Flarum incident-forum adapter

The worker also supports the public Flarum JSON API at a registered host's `/api/discussions` endpoint. It extracts only discussion ID, slug, title and creation/last-posted timestamp. It does not read post content, user relationships, comments, attachments or linked resources. Results are marked as low-confidence unverified claims. As with Discourse, the source must be separately assessed, approved and activated; this adapter does not register or enable a forum.


### Public NodeBB incident-forum adapter

The worker supports public, unauthenticated NodeBB topic metadata through a
registered host's `/api/recent` endpoint. It extracts only topic ID, slug,
title and an optional publication timestamp, then constructs the topic URL
using the registered HTTPS origin. It does not retain post content, teasers,
usernames, user records, attachments or linked resources. Results are
low-confidence unverified claims and cannot establish an incident or personal
exposure. A NodeBB source must be separately assessed, approved and activated;
the adapter does not discover or enable sources.
