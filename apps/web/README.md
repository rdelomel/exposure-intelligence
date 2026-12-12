# Web application

The intended frontend is a TypeScript application deployed to Cloudflare Pages.

Initial UI flows:
- Landing page and plain-language service explanation.
- Identifier ownership verification.
- Investigation progress and results.
- Finding detail with source provenance, discovery date, confidence and severity.
- Remediation guidance.
- Subscription and monitoring management.

Security requirements:
- No third-party analytics pixels or advertising scripts on pages displaying identifiers or findings.
- Do not place sensitive identifiers or findings in URLs, browser telemetry, client error reports or logs.
- Enforce authorisation in the API; frontend route guards are not security controls.
- Use a restrictive Content Security Policy and secure session handling.

No frontend framework or authentication flow is implemented yet.
