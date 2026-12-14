# Railway deployment for the research onion fixture

This is a two-service Railway deployment for the synthetic-only Exposure
Intelligence research fixture. It does not host real breach records, personal
data, credentials, or third-party dumps.

## Important: obtain Railway approval first

Railway's Acceptable Use Policy prohibits operating proxies or anonymisation
services. This deployment runs a Tor hidden service, not a Tor exit relay or
a public SOCKS proxy, but Railway must confirm in writing that this specific
private, synthetic-only research use is permitted before the Tor service is
deployed or started.

Do not attempt to disguise the workload or bypass Railway policy. If Railway
does not approve it, use a provider that explicitly permits Tor hidden services.

## Railway project layout

Create two services in the same Railway project and environment:

| Railway service | Purpose | Dockerfile |
|---|---|---|
| `ei-research-web` | Static synthetic notices | `research-onion/railway/web.Dockerfile` |
| `ei-research-tor` | Tor v3 hidden service | `research-onion/railway/tor.Dockerfile` |

For both services:
- Connect the GitHub repository `rdelomel/exposure-intelligence`.
- Deploy from the `main` branch.
- Set the repository root directory to `/` (repository root).
- Set the custom Dockerfile path to the path in the table above.
- Do not generate a public Railway domain for either service.

Railway builds each service from the repository root, so the Dockerfile paths
and COPY paths above are relative to that root.

## Web service settings

Name the service `ei-research-web`. It listens on port 8080 for private
network traffic. It must not have a public domain.

Railway private DNS for the service is normally:
`ei-research-web.railway.internal`

## Tor service settings

Name the service `ei-research-tor`.

Add this service variable:

```text
WEB_HOST=ei-research-web.railway.internal
```

Attach a Railway Volume to this service only, with mount path:

```text
/var/lib/tor
```

Set this service variable:

```text
RAILWAY_RUN_UID=0
```

Railway mounts volumes as root. The startup script therefore begins as root,
sets restrictive ownership and permissions on the Tor state directory, and
then Tor drops privileges to the `debian-tor` user. Do not change the volume
mount path or run multiple replicas of this service.

Do not add a public domain, public TCP port, SOCKS port, or Tor control port.
The onion virtual port 80 is served through the Tor hidden-service mapping.

## After written approval and deployment

1. Deploy the web service and verify its private service is healthy.
2. Deploy the Tor service only after Railway has confirmed the use is permitted.
3. Check Tor deployment logs for bootstrap completion.
4. Retrieve the onion hostname from the mounted volume using Railway's volume
   file browser or an approved shell/CLI session:
   `/var/lib/tor/ei-research/hostname`
5. Open the hostname in Tor Browser and confirm the synthetic landing page and
   the two `/research/` notices load.
6. Keep the volume attached permanently. Losing it creates a new onion identity.
7. Keep the Cloudflare collector kill switch engaged until a separate
   end-to-end collection test is approved.

The hostname is not a secret. The private key files under
`/var/lib/tor/ei-research/` are secret and must never be committed, pasted into
chat, or exposed in logs. Back up the volume only in encrypted storage.

## Limitations

- This is a test fixture, not a source of real personal exposure intelligence.
- The current collector core has no live Tor transport and is not connected.
- The fixture publishes synthetic incident metadata only.
- Railway private networking is runtime-only; service discovery is not available
  during image build.
- Railway volumes are mounted at runtime, not during image build.
