# AI-assisted incident-research source assessment

The admin Incident Research Sources view presents each registered community source as a review tile. The tile combines source identity, operator-supplied permission basis, terms URL, retention, attribution, review date and the latest AI-generated assessment.

## Workflow

1. Register a source using its public channel URL and official terms URL. New registrations remain `pending_review`, disabled, and are not eligible for activation. The intake form does not ask the operator to pre-fill a permission dossier.
2. Generate an AI assessment. The Worker uses OpenRouter public web search to research the source operator, platform terms, API documentation, permission statements, privacy, retention, security, jurisdiction and attribution.
3. Review the dossier. The dossier covers source identity, operator control, public access, platform terms, collection and processing permission, data categories, privacy, retention, security, jurisdiction and attribution. Findings are labelled `verified`, `inferred`, `unknown` or `contradicted`; missing topics are explicitly filled as unknown, and provider-returned search citations are retained. These labels describe support in public material, not legal permission. The model recommendation is advisory only.
4. An administrator chooses **Approve source** or **Reject source**. Approval is an explicit human attestation that source-owner permission and applicable platform terms have been independently verified for the stated purpose; the system records that attestation and leaves `enabled=0`. Rejection sets `permission_status=rejected` and leaves collection off. The AI recommendation is never the permission basis.
5. Activation remains a separate action with its own rationale and audit event. The activation API refuses to proceed unless the latest AI assessment has been explicitly approved by an administrator. The global `EI_INCIDENT_RESEARCH_ENABLED` dispatch gate still applies.

## Research boundaries

- Public web search only. No Telegram message reads, channel history, private groups, login-gated sources, Tor/onion, leaked datasets, credentials, personal records or attachments.
- Source-provided permission statements are treated as unverified claims.
- Public visibility, a reachable URL or an available API is not permission to collect, process, retain or republish.
- AI findings must cite URLs returned by the provider's web-search annotations. Model-invented evidence URLs are rejected.
- Unknown owner consent or collection rights should be surfaced as unknown and lead to `needs_information`; AI cannot grant permission.
- The AI process does not activate a source or start collection.

## Configuration

Uses the existing runtime-only `OPENROUTER_API_KEY` and optional `OPENROUTER_DISCOVERY_MODEL` Worker variables/secrets. No key is exposed to the browser. Each assessment is bounded to one public-web research request (maximum four search uses) and one schema-constrained assessment request.

## Stored data

Migration `0044_incident_source_ai_assessments.sql` stores the structured assessment, provider citations, model, timestamps and human decision metadata. It does not store page bodies, search snippets, Telegram messages or raw source content.
