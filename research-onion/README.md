# Exposure Intelligence research onion fixture

A synthetic-only Tor v3 onion service for validating the Exposure Intelligence
collection pipeline. It contains fabricated incident notices only. Never host
real personal data, stolen records, credentials, or third-party dumps.

## TerraMaster TOS 6 deployment

This project is designed for Docker Manager → Projects on a TerraMaster NAS.
It uses two containers on an isolated user-defined bridge network:

- `web`: read-only Nginx static fixture; no host port is published.
- `tor`: Tor onion service; its identity is kept in the named Docker volume
  `ei_tor_keys`. It has outbound connectivity to the Tor network and private
  connectivity to the web fixture.
- No SOCKS or Tor control port is enabled.
- No router port forwarding is required for an onion service.

### 1. Prepare the project folder

Create a folder on a NAS data volume, for example:

```text
/Volume1/Docker/research-onion
```

Download the repository to your computer and copy the complete
`research-onion` directory into that folder, preserving its subdirectories.
Alternatively, use the NAS file manager to upload the files.

The folder should contain:

```text
docker-compose.yml
nginx.conf
site/
tor/
```

### 2. Create the Docker project

In TOS 6:

1. Open **Docker Manager → Projects**.
2. Select **Add**.
3. Project name: `ei-research-onion`.
4. Project path: `/Volume1/Docker/research-onion` (use your actual path).
5. Select the `docker-compose.yml` from that folder.
6. Validate the YAML.

Do not select **Clear** when managing this project: TerraMaster documents that Clear removes associated data volumes, which would destroy the persistent onion identity.

### 3. First start and verify

Before starting, review the Compose file and confirm it publishes no host ports.
Start the project and inspect the Tor container logs. Wait for Tor to finish
bootstrapping.

Retrieve the onion address from the Tor container terminal:

```sh
cat /var/lib/tor/ei-research/hostname
```

Open the resulting address in Tor Browser. The landing page links to the
synthetic notices under `/research/`.

If TOS 6's terminal does not permit this command, use the container's log and
terminal features or enable SSH temporarily and run Docker Compose commands
from the NAS shell. Do not expose the Tor SOCKS or control port.

### 4. Persistent identity and lifecycle

- Keep the named volume `ei_tor_keys` when updating/rebuilding the project.
- Never commit, paste, or upload the volume contents or private keys.
- Back up the Tor identity securely and restrict access to NAS administrators.
- If the volume is deleted, Tor generates a new onion address.
- Stopping/removing containers is not the same as deleting the named volume.
- Avoid **Clear** and avoid deleting `ei_tor_keys`.

### 5. Collector onboarding (later)

The current collector is transport-independent and is not connected to this
service. Once the fixture is verified, record the onion hostname in the source
approval workflow. Create and approve a dark-web source registry record and
permission assessment before creating an enabled research target.

The currently deployed NAS fixture hostname is:

```text
qc7ccsu7xnw5jrwyv2epyu6hjndf4hhhx6y55bg5xnpe7azklgjp34ad.onion
```

For the first controlled collector test, scope requests to the two known pages:
`/research/notice-001.html` and `/research/notice-002.html`. The first notice links
to the second so the bounded crawler can discover both at depth 1. Use a page
limit of 2, depth 1, 128 KiB per page and a minimum 5-second request interval.

This hostname is recorded as a proposed NAS fixture target only. It is not
inserted into D1 or enabled by this documentation change: source registry approval,
a permission assessment, and a current review record are still required. Keep
the global research kill switch engaged until the end-to-end test is separately
approved.

## Security and availability notes

- The onion service is reachable by anyone who knows its address; content is
  synthetic and intentionally non-sensitive.
- The NAS must remain powered on and connected for the onion service to be
  reachable.
- Keep TOS and Docker Engine updated; restrict NAS administration to your LAN
  or trusted remote-access path.
- Do not route this service through Pangolin; Tor provides onion reachability.
- This fixture validates collection mechanics and provenance, not whether a
  real email address appears in breach datasets.
