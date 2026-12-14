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
