# Private Source Intelligence Administration

The private administration console is served at `/admin`. It is deliberately absent from the public workspace navigation and carries `noindex,nofollow` metadata. The HTML asset contains no privileged data or API credentials; all data and mutations are protected by server-side account-session checks.

## Bootstrap administrator access

1. Sign in to the normal Exposure Intelligence workspace using the existing passwordless account flow.
2. Open `/admin`. If the signed-in account is not allowlisted, the page displays its account ID and the exact Cloudflare secret setup command.
3. From the Cloudflare Worker project, run:

   ```bash
   uv run pywrangler secret put EI_ADMIN_ACCOUNT_IDS
   ```

4. Enter the account ID shown in the admin page. Multiple administrator account IDs can be comma-separated.
5. Reload `/admin`.

The Worker checks `EI_ADMIN_ACCOUNT_IDS` on every privileged API request against the account ID resolved from the HttpOnly session cookie. A browser-supplied identity header or form value is never trusted. Removing an ID from the secret revokes administrative access at the next request. The page itself is not an access boundary.

## Capabilities

- Run AI-assisted public source discovery from the browser.
- Review candidate evidence, AI prioritisation hints, URL verification status, source classification and access risk.
- Re-verify candidate URLs. Reachability is not proof of ownership, legitimacy, licensing or collection permission.
- Assess each candidate as a separately named source/channel. The channel name and feed URL are stored on the source onboarding and registry records. A platform with multiple independently governed feeds should be represented by separate candidate/channel records.
- Record access, collection, processing, retention and display permissions; terms, privacy, provenance, retention, security and jurisdiction reviews; reviewer rationale and a review due date.
- Approve, reject or defer. Approval is limited to `public_breach_reporting`, leaves collection disabled, and cannot authorise identifier matching.
- Activate an approved channel as a separate action with an activation rationale.
- Inspect public feed operations per approved channel, including poll interval, next due time, last attempt, last successful poll, last outcome and consecutive failures. This is telemetry only and does not validate incident claims or establish individual exposure.
- Review collected public breach-report metadata as accepted, rejected or duplicate.

## Collection boundaries

The public breach-report poller still requires the global Worker setting `EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED=true`, in addition to an individually approved and activated source. This console does not enable that global switch. The existing poller remains metadata-only, bounded and analyst-reviewed. It does not retrieve article bodies, credentials or raw leaked records, and breach reports do not create exposure claims.

Discovery and source-governance actions reuse the existing server-side `EI_SOURCE_DISCOVERY_TOKEN`; report review reuses `EI_PUBLIC_BREACH_REPORT_TOKEN`. These secrets are never sent to the browser. Mutating admin requests require the existing same-origin HTTPS check.

## Deployment

Apply the new D1 migration and deploy the Worker after merging the pull request:

```bash
uv run pywrangler d1 migrations apply exposure-intelligence-db --remote
uv run pywrangler deploy
```

Then configure `EI_ADMIN_ACCOUNT_IDS` as described above.
