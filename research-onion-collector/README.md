# NAS synthetic onion collector test

This is a **manual, one-shot test** against the Exposure Intelligence project's own
synthetic onion fixture. It is not the production scheduler and does not write to D1.

## Files and network boundaries

- `Tor.Dockerfile`, `tor-entrypoint.sh` and `torrc`: dedicated Tor **client** sidecar. The entrypoint initialises the tmpfs data directory with `debian-tor` ownership, then drops privileges before starting Tor.
- `Dockerfile`: minimal Python collector image.
- `docker-compose.yml`: collector can reach only the Tor sidecar on the private
  `collector_internal` network. The Tor sidecar alone joins the outbound network.
- No host ports are published. The SOCKS listener is not exposed to the LAN.
- The collector has no direct network route, no shell tools, no writable app
  filesystem, and no persistent data volume.

The test is deliberately limited to the two synthetic notices on the owned NAS
onion service, `/research/notice-001.html` and the linked
`/research/notice-002.html`. Limits are two pages, depth one, 128 KiB per page,
and at least five seconds between requests.

## Run on TerraMaster TOS 6

1. Copy the repository's `research-onion-collector` folder **and** the
   `apps/cloudflare/src` folder to a common parent directory on the NAS, keeping
   the repository-relative paths intact. Easiest option: download/clone the
   repository to a new folder, without changing your existing onion project.
2. In Docker Manager → Projects, create a separate project using
   `research-onion-collector/docker-compose.yml`.
3. Build/start the project. This starts only the Tor client sidecar; it does
   not start the manual collector by default.
4. Open the Tor container logs and wait until they show
   `Bootstrapped 100% (done): Done`. The SOCKS listener binds only to the
   collector-private network address (172.30.0.2), not the NAS or LAN.
5. Open the project terminal or NAS SSH shell in that project directory and run:

   ```bash
   docker compose --profile manual run --rm collector
   ```

   If TOS uses the legacy command, try `docker-compose --profile manual run --rm collector`.
6. The command should report two accepted pages and two metadata observations.
   The report is printed to the terminal only and is not persisted.

Do not edit the NAS onion service's existing project, its `ei_tor_keys` volume,
or its Tor configuration. Do not publish port 9050. Keep this test manual until
the collector is connected to the approved source registry and audit pipeline.


## One-shot fixture ingestion into Cloudflare D1

The optional control-plane bridge is separate from normal approved-source polling. It accepts only the repository-owned fixture target and maps its observations to the existing `synthetic-fixtures` source-registry entry. It does not enable the global Tor research control or enable the target.

After migration 0027 is deployed and the `TOR_RESEARCH_INGEST_TOKEN` Worker secret is configured (at least 32 characters), run from the repository root:

```bash
export EI_CONTROL_PLANE_URL="https://YOUR-WORKER.workers.dev"
read -rsp "Research ingest token: " EI_CONTROL_PLANE_TOKEN
echo
export EI_CONTROL_PLANE_TOKEN
python research-onion-collector/cloudflare_runner.py --fixture-once
unset EI_CONTROL_PLANE_TOKEN
```

This runs only the fixed owned fixture with the two-page budget and posts the minimised run report to `/internal/v1/research/fixture-runs`. The endpoint rejects any other target and stores only run telemetry and explicit incident metadata. The ordinary `/internal/v1/research/targets` and `/runs` routes remain behind the global Tor research kill switch and current source approvals.

## Incident-queue integration (dark-web channel)

The NAS host-side bridge can also consume the dark-web incident task queue. This is
separate from the one-shot synthetic fixture mode and requires both independent
service credentials:

- `EI_CONTROL_PLANE_TOKEN`: the existing Tor research ingest token, used to fetch
  currently approved Tor target configurations (including the Tor global kill switch).
- `EI_INCIDENT_RESEARCH_TOKEN`: the incident queue token, used only to list, claim
  and submit incident tasks.
- `EI_CONTROL_PLANE_URL`: the HTTPS Worker origin.

After the incident research feature gate is enabled and the source is separately
approved and activated for `incident_research`, configure a matching Tor target
with its own explicit path scope, authorisation reference and current review. Then
run from the NAS host, from this directory:

```bash
read -rsp "Tor research token: " EI_CONTROL_PLANE_TOKEN
echo
export EI_CONTROL_PLANE_TOKEN
read -rsp "Incident research token: " EI_INCIDENT_RESEARCH_TOKEN
echo
export EI_INCIDENT_RESEARCH_TOKEN
export EI_CONTROL_PLANE_URL="https://YOUR-WORKER.workers.dev"
python cloudflare_runner.py --incident-queue
unset EI_CONTROL_PLANE_TOKEN EI_INCIDENT_RESEARCH_TOKEN
```

The bridge re-fetches the Tor target catalogue after claiming a task, so the Tor
global kill switch and target/source approval are checked again before collection.
It runs only the isolated Tor collector with the approved origin, start path and
path prefixes. It submits only the explicit incident metadata and exact page URL;
it does not submit page bodies, credentials, or arbitrary scraped content. The
incident API independently revalidates source permission and creates no exposure
claims. The normal manual/default target run and `--fixture-once` mode are unchanged.

Run this command under a host-level scheduler only after a successful manual test.
Do not place either token in this repository or in the Docker Compose file.

## Source-specific incident notice parser profiles

Each approved research target carries an explicit parser profile. Existing
targets default to `ei_meta_v1`, which continues to require the three Exposure
Intelligence metadata tags. A target may instead use `ransomware_notice_v1`
for public incident-notice pages that do not publish those custom tags.

The ransomware notice profile examines only the HTML title, Open Graph title,
and H1/H2 headings. It classifies explicit ransomware, breach and
security-advisory phrases and generates an opaque reference from the canonical
page URL and bounded heading metadata. A target may override the phrase lists
through its `parser_config_json` object using only `ransomware_terms`,
`breach_terms` and `advisory_terms`. Each value must be a list of at most 20
non-empty phrases, each no longer than 80 characters. An omitted category uses
the built-in defaults; an explicitly empty list disables that category for the
target. Unknown keys and malformed configurations fail closed.

The parser does not inspect body paragraphs, links, file names, attachments,
scripts, forms, credentials or personal records. Publication timestamps are
not treated as incident dates. Parser configuration is returned only after
the global Tor control, source approval, target approval, review date, onion
origin and path scope checks pass. Configuration does not discover targets or
enable collection; the target and global kill switch remain disabled by
default.
