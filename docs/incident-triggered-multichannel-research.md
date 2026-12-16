# Incident-triggered multi-channel research

## Purpose

A qualifying public breach-news observation can create a candidate incident and enqueue
bounded research tasks for independently operated crawler workers. This is an orchestration
queue, not a crawler implementation. It does not fetch Telegram, deep-web or dark-web
content from the Cloudflare Worker and does not create exposure claims.

## Flow

1. The approved public RSS/Atom poller or authenticated report-intake endpoint stores
   metadata-only report observations.
2. Headlines matching the conservative breach/incident vocabulary create a deduplicated
   incident candidate. The headline is a lead, not proof; organisation and incident date
   remain unknown unless independently supplied.
3. When `EI_INCIDENT_RESEARCH_ENABLED=true`, one task per channel is created:
   `open_web`, `public_telegram`, `deep_web`, and `dark_web`.
4. A channel receives a queued task only when at least one source is approved, enabled,
   current and explicitly permitted for `incident_research`. Other channels receive a
   `skipped/no_approved_sources` task so that missing coverage is visible.
5. A crawler worker claims its channel task, searches only the listed source IDs and
   submits metadata-only evidence. Source approval is rechecked at result submission.
6. Evidence remains attached to the incident and original source provenance. It is not
   converted into an exposure claim. Analyst review remains a separate decision.

## Initial Australian news feed pack

The repository catalogue now includes these candidate feeds. All five are **pending and
disabled**. Their presence in TOML is not permission to collect, display or republish.
Complete an individual terms/licence, privacy, attribution, retention and jurisdiction
assessment in the source-governance console before registering and activating any source.

| Publisher | Feed | Initial role |
|---|---|---|
| ABC News Australia | `https://www.abc.net.au/news/feed/51120/rss.xml` | Broad Australian incident discovery |
| iTnews | `https://www.itnews.com.au/RSS/rss.ashx` | Australian technology/cyber reporting |
| The Guardian Australia | `https://www.theguardian.com/au/rss` | General Australian news discovery |
| CyberSecurity Hunter | `https://cybersecurityhunter.com/category/data-breaches/feed/` | Secondary breach discovery |
| CyberSecurity Hunter | `https://cybersecurityhunter.com/category/incident-updates/feed/` | Incident updates and corroboration leads |

Store feed metadata only. Do not retain article bodies, excerpts, images, enclosures or
full scraped pages. CyberSecurity Hunter is a secondary source: its tracker entries and
source links must be treated as leads, not as primary confirmation.

## Channel mapping

The existing source registry `channel_name` is used to map an approved source to a
crawler channel. Use a channel label containing one of:

- `open web`, `media`, or `disclosure` → `open_web` (source type `public`)
- `telegram` → `public_telegram` (source type `community`)
- `deep` → `deep_web` (source type `commercial` or `community`)
- `dark` or `onion` → `dark_web` (source type `dark_web`)

The source-assessment console now records `permitted_purposes`; select `incident_research` explicitly alongside `public_breach_reporting` where both uses are permitted. Every source must separately list `incident_research` in `permitted_purposes_json`,
have current approval evidence, and be enabled. A source approved only for
`public_breach_reporting` is not automatically approved for incident research.

## Worker API

All endpoints use the separate server-side secret `EI_INCIDENT_RESEARCH_TOKEN`
(minimum 32 characters). Do not put it in browser code, URLs, task payloads or logs.

- `GET /internal/v1/incident-investigations?status=all`
- `POST /internal/v1/incident-investigations/{incident_id}/dispatch` to queue/requeue eligible channels after enabling dispatch or approving sources
- `GET /internal/v1/incident-investigations/tasks?channel=open_web&status=queued`
- `POST /internal/v1/incident-investigations/tasks/{task_id}/claim`
  with `{"worker_id":"web-worker-01"}`
- `POST /internal/v1/incident-investigations/tasks/{task_id}/results`

A task contains an incident query bundle, channel, and the exact approved `source_ids`
available to that channel. A worker must not expand beyond those sources or its separately
approved collection scope.

Result observations accept only:
- source ID and opaque source reference;
- source URL on the exact approved source origin;
- title, evidence type and reported-status classification;
- optional incident date and controlled data-category labels;
- confidence score and timezone-aware observation timestamp.

The API rejects unassigned sources, stale/revoked source approvals, wrong origins,
unsupported channels and unrecognised fields. It does not accept article bodies, Telegram
message bodies, credentials, raw personal data, leaked records, attachments or datasets.

## Configuration

- `EI_INCIDENT_RESEARCH_ENABLED=true` enables automatic task creation. It is off unless
  explicitly configured.
- `EI_INCIDENT_RESEARCH_TOKEN` authenticates crawler workers.
- The existing `EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED` remains an independent gate for
  scheduled public-feed polling.
- Each crawler worker must poll only its own channel, claim tasks, and submit results.
  A queued task is not evidence that a crawler ran. Task status and returned evidence are
  the operational proof.

## Current limitations

- The initial headline classifier is deliberately conservative and title-only. It may
  miss incidents described without breach vocabulary and may create false-positive leads.
- Cross-publisher correlation is strongest when a source supplies a verified organisation
  label and incident date. Otherwise a title fingerprint is used; analyst merging is still
  required for differently worded reports.
- The queue exposes the same contract to all four channel workers. Each separately
  deployed crawler must implement the poll/claim/result calls; this API does not silently
  start an external NAS process.
- A completed research task means the worker submitted its result. It does not mean the
  incident or every claim in that result has been independently verified.
