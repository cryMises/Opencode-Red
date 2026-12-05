---
name: offensive-api-security
description: "Review REST, gRPC, and WebSocket APIs for broken authorization, token, schema, rate-limit, SSRF, and lifecycle weaknesses, then harden and verify each control with owned test accounts."
---

# API Security Review and Hardening

Review API authorization, input handling, resource limits, transport controls, and lifecycle; fix and verify each control.

## Use when

- Designing or code-reviewing REST, gRPC, or WebSocket APIs.
- Auditing object/function-level authorization and tenant isolation.
- Hardening token validation, request schemas, rate limits, or URL-fetch parameters.

## Procedure

1. Inventory routes, versions, owners, transports, and data classes.
2. Map each route to a required permission; flag routes with no explicit policy.
3. Test object-level authorization with two accounts you own (see Verify).
4. Inspect token validation: signature, `iss`, `aud`, `exp`, `nbf`, scope, revocation.
5. Trace each request field to its binding target; reject anything outside the DTO.
6. Check rate, quota, pagination, payload, timeout, and concurrency limits.
7. Repeat authz and limit checks on gRPC methods and WebSocket messages.
8. Reconcile live routes against the registry; add detection and remediate.

## OWASP API Top 10 mapping

| Risk | Control | Verify |
|------|---------|--------|
| API1 BOLA | Authorize object after load; scope queries by tenant/owner | A reads B's object → 403/404, no data |
| API2 Broken Auth | OAuth 2.1/OIDC, short-lived tokens, strict claims, MFA | Expired/wrong-aud/revoked tokens rejected |
| API3 Property Auth | Serializer and request DTO allowlists | Privileged field ignored; internal fields omitted |
| API4 Resource Use | Per-identity/IP/tenant limits, quotas, caps | 429 + `Retry-After`; oversized page/body refused |
| API5 BFLA | Deny-by-default routes; isolated admin routes | Non-admin token → 403, no side effect |
| API6 Sensitive Flows | Per-flow throttle, step-up auth, server invariants | Repeated/out-of-order steps rejected |
| API7 SSRF | Destination allowlist, egress policy, no raw URLs | Placeholder internal host blocked pre-request |
| API8 Misconfig | Hardened gateway, CORS allowlist, no debug surfaces | Clean headers/errors; docs require auth |
| API9 Inventory | Version registry, deprecation, discovery | Live set matches registry; retired routes 410 |
| API10 Unsafe Upstream | Validate, bound, and time out upstream calls | Malformed/oversized upstream rejected |

## Object and function authorization

- Load the object, then check subject + tenant + action on it before any read or write.
- Scope every query by tenant and owner at the data layer, not in the handler.
- Deny by default centrally; unknown route, action, or role fails closed.
- Return 404 for cross-tenant objects; keep admin routes on a separate listener.

## Token checks

- Require OAuth 2.1/OIDC: authorization code + PKCE; client credentials only for service calls.
- Validate signature, `iss`, `aud`, `exp`, `nbf`, algorithm allowlist, clock skew, max age.
- Short-lived access tokens; rotate refresh tokens on use and detect reuse.
- Rotate session IDs after login and privilege change; require MFA for admin actions.

## Input and mass assignment

- Validate all inputs against a schema at the edge and handler; reject unknown fields.
- Bind to an explicit DTO, never a persistence model; set privileged fields only in server logic.
- Enforce `Content-Type` (415 on mismatch); reject duplicate parameters; parse once.

## Rate and resource limits

- Token-bucket limits per identity, IP, and tenant; return 429 with `Retry-After`.
- Quotas for exports, reports, and searches per account and billing period.
- Cap `limit`/`per_page`, require cursor paging, clamp oversized values.
- Cap body size and field length; set timeouts, deadlines, and circuit breakers.

## SSRF-safe URL handling

- Accept stored integration IDs resolved from an approved registry, not raw URLs.
- Allowlist scheme, host, and port; compare the canonical resolved form.
- Block private, loopback, link-local, and metadata ranges at the egress layer.

## gRPC and WebSocket checks

- Disable gRPC reflection in production; require mTLS for service-to-service with TLS 1.3.
- Derive identity from the verified credential, not `x-user-role` or metadata headers.
- Map each gRPC method to a permission in an interceptor; unknown methods fail closed.
- Authenticate WebSocket at handshake; allowlist `Origin` explicitly.
- Authorize every message and channel; never broadcast across users; cap size and rate.

## Inventory and lifecycle

- Generate a registry from gateway and service definitions; reconcile against live traffic.
- Treat undocumented routes as findings; decommission shadow and zombie APIs.
- Version explicitly; return 410 and remove routing for retired versions.
- Protect Swagger/OpenAPI, introspection, metrics, and Actuator with auth and network rules.

## Detection signatures

- Alert on `403`/`404` spikes by subject, tenant, or route.
- Alert on many distinct object IDs per subject with a high denial ratio.
- Alert on body keys outside `schema.allowed_fields` (mass-assignment probes).

## Verify

Use staging and two accounts you own; each check asserts expected behavior, not access.

- [ ] BOLA: A reads B's object → 403/404, no data, no state change.
- [ ] BFLA: non-admin token on admin route → 403, no side effect.
- [ ] Tokens: expired, revoked, wrong-audience, and wrong-issuer all rejected.
- [ ] Mass assignment: unknown privileged field rejected or ignored; object unchanged.
- [ ] Input: wrong `Content-Type` and duplicate params → 415/400, no coercion.
- [ ] Limits: documented caps return 400/413/429.
- [ ] SSRF: placeholder internal host you control → error before any connection.
- [ ] WebSocket: disallowed Origin and missing session both fail the handshake.

```bash
curl -s -o /tmp/body.json -w "%{http_code}\n" -H "Authorization: Bearer $TOKEN_A" \
  "https://app.example.test/api/v1/orders/ORD_OWNED_BY_B"   # expect 403/404
jq -e 'has("id") or has("ownerId")' /tmp/body.json && echo LEAK
```

## Remediate

- [ ] Authorize each object after load; deny by default; isolate admin routes.
- [ ] OAuth 2.1/OIDC, short-lived tokens, strict claims, rotation, managed keys, MFA.
- [ ] Schema validation, DTO allowlists, strict `Content-Type`, generic errors.
- [ ] Per-identity/IP/tenant limits, quotas, paging and payload caps, timeouts.
- [ ] Allowlisted SSRF destinations with egress policy and no unapproved redirects.
- [ ] gRPC reflection off, mTLS, metadata validation, per-method authz, size caps.
- [ ] WebSocket handshake auth, Origin allowlist, per-message authz, size/rate limits.
- [ ] Inventory registry, deprecation policy, restricted docs, CORS allowlist, headers.

## References

- OWASP API Security Top 10 2023: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP REST Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html
- RFC 6749 OAuth 2.0: https://datatracker.ietf.org/doc/html/rfc6749
