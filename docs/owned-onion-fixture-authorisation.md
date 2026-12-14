# NAS-owned synthetic onion fixture authorisation

## Purpose

This document records the narrow test scope for the owner-operated synthetic onion
service used to validate the Exposure Intelligence Tor research collector. It is
not permission to access, collect or process any third-party onion service or
real-world breach material.

## Authorised test source

- Onion origin: `http://qc7ccsu7xnw5jrwyv2epyu6hjndf4hhhx6y55bg5xnpe7azklgjp34ad.onion`
- Permitted path prefix: `/research`
- Start path: `/research/index.html`
- Maximum pages per run: 3
- Maximum depth: 1
- Maximum bytes per page: 131,072
- Minimum interval between requests: 5 seconds
- Transport: the isolated NAS Tor SOCKS sidecar only

## Permitted processing

The test runner may retrieve the HTML pages in the approved path scope solely to
extract the explicit Exposure Intelligence metadata tags:

- `ei:incident-type`
- `ei:incident-date`
- `ei:source-reference`

It may calculate a SHA-256 fingerprint of each canonical page URL and submit
those metadata fields, the fingerprint and collection telemetry to the
Exposure Intelligence D1 research repository.

## Prohibited processing

The collector must not:

- follow links outside the same onion origin and `/research` path scope;
- follow redirects, submit forms, authenticate, download files or bypass access
  controls;
- collect page bodies, arbitrary page text, personal identifiers, passwords,
  cookies, tokens or stolen records;
- access any other onion service under this authorisation.

## Retention and review

This is a synthetic integration fixture, not an intelligence source for customer
matching. Retain only the incident metadata and run telemetry needed to verify
the integration. Delete the test target and its run/observation records when the
integration test is complete. Review this authorisation before extending the
path scope, page/depth/byte budgets, or collection purpose.

The D1 source and target are intentionally registered as disabled and pending
review. This document does not switch on the global Tor research control or
approve any other source.
