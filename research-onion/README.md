# Exposure Intelligence research onion fixture

This is a deliberately small, synthetic-only onion service used to validate the
Exposure Intelligence collector. It is not a breach database and must never host
real personal data, stolen records, credentials, or third-party dumps.

## Hosting decision

Preferred deployment target: Railway, using the separate two-service setup in
[`railway/README.md`](railway/README.md). Railway Volumes can preserve the Tor
v3 identity, and private networking keeps the synthetic web fixture off the
public internet. However, Railway's Acceptable Use Policy restricts proxies and
anonymisation services. Obtain written approval for this specific hidden-service
research use before deploying or starting Tor. If Railway declines, use a
provider that explicitly permits Tor hidden services.

Keep the Cloudflare Worker/D1/Queues as the intelligence platform and the
Railway services as the isolated test onion endpoint.

Tor Project setup guidance:
https://community.torproject.org/onion-services/setup/

## Isolation

- The web fixture is reachable only on a private Docker network.
- Only the Tor container has outbound Internet access.
- Tor exposes no SOCKS or control port.
- The onion service maps virtual port 80 to the fixture web server.
- The hidden-service key directory is stored in a persistent Docker volume.
- The fixture serves only static synthetic research notices.
- No host ports are published.
- The generated onion hostname is an identifier, not a secret. The private key
  material in the Docker volume is secret and must be backed up securely.

## Deploy on a clean Debian/Ubuntu VPS

Install Docker Engine and the Docker Compose plugin using the official Docker
instructions for the VPS distribution. Then:

```bash
git clone https://github.com/rdelomel/exposure-intelligence.git
cd exposure-intelligence/research-onion
docker compose up -d --build
docker compose logs -f tor
```

Get the v3 onion address:

```bash
docker compose exec tor cat /var/lib/tor/ei-research/hostname
```

Open that address in Tor Browser. The root page links to the synthetic notices
under `/research/`.

## Lifecycle and key protection

- Keep the `ei_tor_keys` Docker volume when updating the fixture.
- Never commit, paste, or upload the volume contents or private keys.
- Back up the volume encrypted and restrict access to the VPS administrator.
- If the volume is lost, Tor will generate a new onion identity.
- To stop the service: `docker compose down`.
- To remove it and its identity: `docker compose down -v` (destructive).

## Collector onboarding

The current collector is transport-independent and is not connected to this
service. Once deployed, record the hostname in the source approval workflow.
Create a dark-web source registry record, complete its permission assessment,
and explicitly approve/enable it before creating an enabled research target.
Use the path prefix `/research`, page limit 5, depth 1, 128 KiB per page and a
minimum 5-second request interval. Keep the global Tor research kill switch
engaged until a separate end-to-end test is approved.

Do not add the generated onion hostname or source target to a migration. It is
environment-specific configuration.
