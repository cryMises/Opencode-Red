---
name: offensive-api-security
description: "Defensive engineering and authorized verification guidance for API-driven systems across REST, gRPC, and WebSocket transports. Covers the OWASP API Security Top 10 2023 mapping from risk to design control and verification, OAuth 2.1/OIDC token design, object- and function-level authorization with policy-as-code and tenant scoping, input schema validation and mass-assignment prevention, resource-consumption controls, SSRF-safe URL handling, gRPC and WebSocket hardening, API inventory and lifecycle management, detection and monitoring signatures, a safe verification checklist using owned test accounts, and remediation steps. Use when designing, code-reviewing, hardening, monitoring, or performing authorized defensive assessment of APIs."
---

# API Security — Design, Verification, and Defense

This skill explains how API authorization, input handling, and transport controls fail,
how to design them correctly, how to confirm they behave as intended, and how to detect
abuse at runtime. It is written for defensive practitioners: API developers, platform
and security engineers, code reviewers, SOC analysts, and authorized assessors on systems
they own or are explicitly contracted to test.

## Authorization and Scope

- Only test systems you own or have **written authorization** to assess. Authorization
  must name the hosts, API versions, environments, and accounts in scope.
- Agree a **defined scope** and **rules of engagement** before sending any request that
  is not part of normal product use. Keep a written record of the approval.
- Respect applicable law, contracts, and data-processing obligations. Testing without
  authorization can be unlawful even when the intent is defensive.
- Prefer non-production environments. Production checks must be explicitly approved and
  limited to benign, read-only assertions against accounts you control.
- Never test third-party APIs, partner integrations, or shared infrastructure outside
  your tenancy, even indirectly through a target application (for example via a webhook
  or import URL).
- Use synthetic data. Never use real customer identifiers, production credentials, or
  live personal data in test requests.

## Why API Security Fails

APIs concentrate trust decisions in code paths that are easy to get subtly wrong:

- **Authorization is per-endpoint, not per-object.** A route checks that a caller is
  logged in, but not that the caller owns the record being read or written.
- **Clients are trusted to send only expected fields.** Request bodies are bound
  directly to internal models, so extra properties reach privileged fields.
- **Tokens are long-lived and loosely validated.** Signature checks pass, but issuer,
  audience, expiry, and revocation are not enforced.
- **Consumers define the contract.** Schemas, documentation, and debug surfaces are
  exposed because they were convenient during development.
- **Transports differ.** gRPC and WebSocket endpoints can sit outside the middleware
  that protects REST, leaving them with weaker authentication and limits.
- **Inventory drifts.** Old versions, shadow deployments, and internal-only routes stay
  reachable long after their owners believe they are gone.

Prefer architectural fixes — centralized authorization, strict schemas, and default-deny gateways — over per-route patches.

## OWASP API Security Top 10 2023 — Defensive Mapping

| Risk | Design control | Verification |
|------|----------------|--------------|
| **API1:2023** Broken Object Level Authorization | Resolve the object, then authorize the subject against it on every request; scope queries by tenant and owner. | With two accounts you own, request your own object (allowed) and the other account's object (403/404, no data). |
| **API2:2023** Broken Authentication | OAuth 2.1/OIDC with short-lived access tokens, strict issuer/audience checks, rotation, MFA for sensitive actions. | Confirm expired, wrong-audience, and revoked tokens are rejected; confirm session rotation after privilege change. |
| **API3:2023** Broken Object Property Level Authorization | Response serializers expose an explicit allowlist; request binding uses an allowlist; reject unknown fields. | Submit a body with a privileged property and confirm it is ignored or rejected; confirm responses omit internal fields. |
| **API4:2023** Unrestricted Resource Consumption | Per-identity, per-IP, per-tenant rate limits; quotas; pagination caps; payload caps; timeouts and circuit breakers. | Confirm 429 with `Retry-After` at the documented threshold; confirm oversized pages and bodies are refused. |
| **API5:2023** Broken Function Level Authorization | Deny-by-default route policy; role and scope checks in centralized middleware; admin routes on a separate listener or gateway. | Call an admin route with a non-admin token you own; confirm 403 and no side effect. |
| **API6:2023** Unrestricted Access to Sensitive Business Flows | Per-flow throttles, step-up authentication, anti-automation controls, and business invariants enforced server-side. | Confirm the flow rejects repeated or out-of-order steps and enforces documented limits. |
| **API7:2023** Server-Side Request Forgery | Outbound URL allowlist, egress filtering, no raw user-supplied URLs in server-side fetches. | Point a URL parameter at a placeholder internal host you control; confirm it is blocked before any request is made. |
| **API8:2023** Security Misconfiguration | Hardened gateway defaults, CORS allowlists, security headers, disabled debug surfaces, no stack traces in errors. | Review headers and error bodies; confirm docs and management endpoints require authentication. |
| **API9:2023** Improper Inventory Management | Version registry, deprecation policy, decommissioning checklist, continuous discovery of undocumented routes. | Compare the live route set against the registry; confirm retired versions return 410 and are unreachable. |
| **API10:2023** Unsafe Consumption of APIs | Treat upstream responses as untrusted; validate, bound, and time out third-party calls; never forward credentials blindly. | Confirm malformed or oversized upstream responses are rejected and do not propagate to clients. |

## Authentication and Authorization Design

### Token and session design

- Use **OAuth 2.1 / OIDC** for delegated access. Prefer authorization code with PKCE;
  avoid implicit and password grants. Use client credentials only for service-to-service
  calls with narrow scopes.
- Issue **short-lived access tokens** (minutes) and rotate refresh tokens on use. Bind
  refresh tokens to the client and detect reuse.
- Validate **signature, `iss`, `aud`, `exp`, `nbf`, and scope** on every request. A
  valid signature alone is not authorization. Reject tokens minted for another service.
- Consider **sender-constrained tokens** where the threat model warrants it: DPoP or
  mutual-TLS-bound tokens reduce the value of a stolen bearer token.
- **Rotate session identifiers** after login, privilege change, and re-authentication;
  invalidate all sessions on password reset, and require **MFA** with phishing-resistant
  factors for administrative actions.
- Manage **keys** in a KMS/HSM with documented rotation, `kid` selection, and an overlap
  window so old tokens remain verifiable during rollover. Never ship signing keys in
  source or client bundles. Configure validation with an explicit issuer, audience,
  algorithm allowlist, clock skew, and maximum token age.

### Object-level authorization (BOLA prevention)

Broken object level authorization is the most common API flaw. The fix is a consistent
pattern, not a per-route reminder:

- **Authorize the object, not just the route.** After loading the record, check that the
  caller's subject, tenant, and role permit the requested action on that record.
- **Scope every query by tenant and owner** at the data layer, so a missing check cannot
  return another tenant's rows.
- **Deny by default, centrally.** Unknown routes, actions, and roles are refused; put the
  decision in middleware or a policy engine rather than duplicating it in handlers.
- **Prefer 404 for cross-tenant objects** to avoid confirming that an identifier exists.

```ts
// Pseudocode: resolve, scope, then authorize before any field is read or written.
async function loadOrder(ctx: RequestContext, orderId: string): Promise<Order> {
  const order = await db.orders.find(orderId);
  if (!order) throw new NotFound();                          // unknown id -> 404
  if (order.tenantId !== ctx.tenantId) throw new NotFound();  // cross-tenant -> 404
  if (!ctx.subject.can("order:read", order)) throw new Forbidden(); // 403
  return order;
}
```

### Function-level authorization (BFLA prevention)

- Define routes with an explicit required permission; routes without one fail closed.
- Keep administrative and internal routes on a separate listener, gateway, or network
  segment, not merely behind a different path prefix.
- Check authorization in the handler that performs the side effect, not only in a
  client-side menu or a gateway rule that a new route may miss.
- Express policy as code so reviews and tests cover it:

```rego
# OPA/Rego sketch: deny unless the caller holds the action's scope in this tenant
default allow := false

allow if {
  input.subject.tenant == input.resource.tenant
  required := data.permissions[input.action]
  some scope in input.subject.scopes
  scope == required
}
```

### The two-account verification method

This is the safe, standard way to confirm object-level authorization without touching
anyone else's data. Use **two accounts you own** in a staging environment: account A
(the caller) and account B (the owner of a test object).

1. As account A, create or note an object owned by account A. Confirm A can read it.
2. Note the identifier of a test object owned by account B.
3. As account A, request account B's object **once**.
4. Confirm the response is `403` or `404` and that the body contains **no** object data,
   field names, counts, or existence hints.
5. Repeat for each supported verb (read, update, delete) and across tenants; confirm the
   same result with no state change.

```bash
# Safe assertion: caller A requests B's object; expect 403/404 and no payload.
# Hosts and IDs are placeholders owned by the tester.
curl -s -o /tmp/body.json -w "%{http_code}\n" \
  -H "Authorization: Bearer $TOKEN_ACCOUNT_A" \
  "https://app.example.test/api/v1/orders/ORD-ACCOUNT-B-001"

# The body must not disclose the object; assert it is empty or a generic error.
jq -e 'has("id") or has("ownerId") or has("items")' /tmp/body.json && echo "LEAK"
```

Do not enumerate identifiers, sweep ranges, or test objects you do not own. A single
targeted assertion with your own accounts proves the control.

## Input Handling and Schema Validation

Treat every request body, query string, path segment, header, and message as untrusted.

- **Validate against a schema** generated from OpenAPI, JSON Schema, or protobuf, and
  enforce it at the edge and again in the handler.
- **Reject unknown fields** rather than silently dropping them. Silent dropping hides
  client bugs and can mask attempted property injection.

```json
{ "type": "object", "additionalProperties": false,
  "required": ["name", "quantity"],
  "properties": { "name": { "type": "string", "maxLength": 200 },
                  "quantity": { "type": "integer", "minimum": 1, "maximum": 1000 } } }
```

- **Use mass-assignment allowlists.** Bind request data to an explicit DTO of
  client-settable fields; never bind directly to a persistence model. Privileged fields
  such as role, tenant, balance, and ownership are set only by server logic.
- **Enforce `Content-Type`.** Accept only the declared format, reject mismatches with
  `415`, and parse with a strict parser. Do not auto-detect or fall back across formats.
- **Defend against parameter pollution.** Define whether repeated parameters are allowed;
  if not, reject duplicates. Do not let the last or first value win implicitly. Parse
  query strings once, in one place.
- **Canonicalize before comparing.** Normalize case, Unicode, percent-encoding, and path
  segments before authorization or allowlist checks, and return **generic errors** that do
  not echo stack traces, SQL, internal hostnames, or validation internals.

```ts
// Pseudocode: allowlist binding, not model binding.
const input = CreateOrderSchema.strict().parse(req.body); // throws on unknown keys
const order = await orders.create({
  ...input,                 // only schema-approved fields
  tenantId: ctx.tenantId,   // server-controlled
  ownerId: ctx.subject.id,  // server-controlled
  status: "pending",        // server-controlled
});
```

## Resource Consumption Controls

Unbounded work is both an availability risk and a cost risk. Apply limits at the edge
and in the service:

- **Rate limits per identity, per IP, and per tenant.** Use token-bucket limits with
  documented thresholds; return `429` and `Retry-After`.
- **Quotas** for expensive operations (exports, reports, searches) per account and per
  billing period.
- **Pagination caps**: enforce a maximum `limit`/`per_page`, require cursor or bounded
  offset paging, and reject or clamp oversized values rather than honoring them.
- **Payload size limits** at the gateway and in the parser, plus per-field length caps.
- **Timeouts, deadlines, circuit breakers, and bulkheads** on inbound requests and every
  outbound dependency, so one slow dependency cannot exhaust the pool.
- **Cost controls**: budget alerts, per-tenant spend limits, and anomaly detection.

```yaml
rate_limits:
  per_identity: { requests: 600, window: 60s, burst: 60 }
  per_ip:       { requests: 1200, window: 60s, burst: 120 }
  per_tenant:   { requests: 20000, window: 60s }
limits: { max_body_bytes: 1048576, max_page_size: 100,
          request_timeout: 10s, upstream_timeout: 3s }
```

## SSRF via API Parameters

Any parameter that accepts a URL, host, webhook target, import source, or image address
is an outbound-request primitive. If the server fetches it verbatim, the caller controls
where the server connects.

- **Prefer identifiers over URLs.** Accept a stored integration ID and resolve the
  destination server-side from an approved registry.
- **Allowlist destinations** by scheme, host, and port; reject everything else. Compare
  against the canonical, resolved form.
- **Block private, loopback, link-local, and cloud metadata ranges** at the egress layer,
  not only in application string matching.
- **Re-resolve and pin** the destination after validation to avoid DNS-based changes
  between check and use.
- **Do not follow redirects** to unapproved hosts, and **constrain egress** with network
  policy or a forward proxy that reaches only approved destinations.

For payload construction, protocol smuggling, and DNS-rebinding analysis, see the
`offensive-ssrf` skill. This skill covers API design and egress controls.

## gRPC Hardening

gRPC endpoints frequently sit outside the REST gateway and inherit weaker defaults.

- **Disable server reflection in production.** Register it only in development builds;
  reflection exposes the full service and message surface.
- **Use mutual TLS** for service-to-service calls. Require and verify client certificates
  against a trusted CA; set a modern minimum TLS version.
- **Validate metadata** as untrusted input. Do not trust identity or role headers
  (`x-user-role`, `x-forwarded-for`, custom auth headers) unless a trusted proxy sets
  them and strips client-supplied values first. Derive identity from the verified
  credential, not from arbitrary metadata.
- **Enforce method-level authorization** in an interceptor that maps each full method
  name to a required permission and fails closed for unknown methods.
- **Cap message sizes** on send and receive, and cap concurrent streams per identity.
- **Propagate deadlines** through every downstream call, and **log and rate-limit** by
  method and identity; treat reflection and admin services as high-sensitivity.

```go
// Production: reflection is not registered; mTLS is mandatory.
if cfg.Environment == "development" {
    reflection.Register(grpcServer)
}
creds := credentials.NewTLS(&tls.Config{
    MinVersion: tls.VersionTLS13,
    ClientAuth: tls.RequireAndVerifyClientCert,
    ClientCAs:  clientCAPool,
})
grpcServer := grpc.NewServer(
    grpc.Creds(creds),
    grpc.MaxRecvMsgSize(4<<20), grpc.MaxSendMsgSize(4<<20),
    grpc.ChainUnaryInterceptor(authzInterceptor, deadlineInterceptor),
)
```

## WebSocket Hardening

WebSocket connections are long-lived and often authenticated once, then trusted for the
life of the socket.

- **Authenticate at the handshake**, before the upgrade completes. Reject unauthenticated
  upgrades with `401`; do not accept a connection and wait for a login message.
- **Validate `Origin`** against an explicit allowlist. Browsers do not apply the
  same-origin policy to WebSockets, so a missing check enables cross-site WebSocket
  hijacking (CSWSH).
- **Bind the connection to the session** and re-check session validity on a schedule and
  on privilege change; close the socket when the session expires or is revoked, and expire
  idle connections.
- **Authorize every message**, not just the connection. A subscriber must be allowed to
  read each channel or object it references.
- **Set message size and rate limits** per connection and per identity; close or throttle
  on breach.
- **Never broadcast across users.** Route messages by authenticated subject and channel
  membership; do not fan out to all connections on a shared topic.

```ts
// Pseudocode: strict Origin allowlist and session check before upgrade.
const allowedOrigins = new Set(["https://app.example.test"]);
wss.on("upgrade", (req, socket) => {
  if (!allowedOrigins.has(req.headers.origin ?? "")) return socket.destroy();
  if (!verifySession(req)) return socket.destroy(); // 401 before upgrade
});
```

For CSWSH, keep an Origin allowlist and, where the client model allows, a token that is
not automatically attached by the browser (for example a header or subprotocol token)
rather than cookie-only authentication.

## API Inventory and Lifecycle

- **Maintain a registry** of every route, version, owning team, and data classification.
  Generate it from the gateway and service definitions, then reconcile it against observed
  traffic and reachable routes to find shadow and zombie APIs. Undocumented routes are a
  finding, not a curiosity.
- **Version explicitly.** Support a bounded number of versions; publish a deprecation
  timeline; return `410` and remove routing for retired versions.
- **Restrict documentation and management surfaces.** Swagger UI, OpenAPI JSON, GraphQL
  introspection, health/metrics, and Actuator endpoints require authentication and network
  restriction, or are disabled in production.
- **Harden the gateway** with default-deny routing, explicit upstreams, request size and
  timeout limits, and schema validation at the edge.
- **CORS**: use an explicit origin allowlist; never reflect arbitrary origins; never
  combine wildcard origins with credentials. Reject `null` origins.
- **Security headers**: HSTS, `X-Content-Type-Options: nosniff`, a restrictive
  `Content-Security-Policy` where relevant, `Cache-Control: no-store` on sensitive
  responses, and removal of version-revealing headers such as `Server` and `X-Powered-By`.

```nginx
# Illustrative gateway settings: cap bodies, hide versions, set headers.
server_tokens off;
client_max_body_size 1m;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
# CORS is handled by an allowlist in the app or gateway, not by reflecting Origin.
```

## Detection and Monitoring

Log authorization decisions, not just outcomes, and alert on patterns that indicate
probing or a broken control.

- **Authorization-failure spikes**: a rise in `403`/`404` for one identity, tenant, or
  route. Track the subject, route, and target object.
- **Object-identifier scanning**: many distinct object IDs requested by one identity in a
  short window, especially IDs the subject does not own.
- **`429` bursts** across one identity or IP, and repeated threshold crossings.
- **Unusual methods and override headers**: `TRACE`, unexpected verbs, and
  `X-HTTP-Method-Override` where the platform does not require it.
- **gRPC reflection calls** in production, and admin or internal methods invoked by
  non-service identities.
- **WebSocket anomalies**: handshake `Origin` values outside the allowlist, connection
  churn, oversized or high-rate messages, and subscriptions to unreadable channels.
- **Mass-assignment attempts**: bodies carrying privileged keys (`role`, `is_admin`,
  `tenant_id`, `balance`, `permissions`) that the schema does not define.
- **Egress to internal ranges**: outbound connections from API workers to private,
  loopback, link-local, or metadata destinations.

```text
alert authz_failure_spike when count(outcome in ["403","404"]) by subject > 50 / 5m
alert object_enumeration when distinct(target.object_id) by subject > 100 / 10m
  and ratio(denied / total) > 0.8
alert mass_assignment_probe when body has a key not in schema.allowed_fields
alert grpc_reflection_prod when rpc.method endswith "ServerReflectionInfo" and env == "production"
alert egress_internal when outbound.dst_ip in private_or_linklocal_ranges
```

Also alert on gateway configuration drift: a route added without a required permission, a
new upstream, or an origin added to CORS outside change control.

## Safe Verification Checklist

Use staging and accounts you own. Every check below is an assertion about expected
behavior, not an attempt to gain access.

- [ ] Confirm the environment is staging or an approved production window.
- [ ] Use two accounts you own (A and B) and objects you created.
- [ ] BOLA: request B's object as A; expect `403`/`404` and **no** object data.
- [ ] BFLA: call an admin route as a non-admin account; expect `403` and no side effect.
- [ ] Authentication: confirm expired, revoked, wrong-audience, and wrong-issuer tokens
      are rejected; confirm rotation after privilege change.
- [ ] Mass assignment: submit an unknown privileged field; expect rejection or that it is
      ignored, and confirm the stored object is unchanged.
- [ ] Input: send wrong `Content-Type` and duplicate parameters; expect `415`/`400`, not
      silent coercion.
- [ ] Limits: confirm documented pagination caps, payload caps, and rate limits return the
      expected `400`/`413`/`429`.
- [ ] SSRF: point a URL parameter at a placeholder internal host you control; expect a
      validation error before any outbound connection.
- [ ] gRPC: reflection is unavailable in production and unauthenticated calls are rejected.
- [ ] WebSocket: a disallowed `Origin` and an absent session both fail the handshake.
- [ ] Docs: Swagger/OpenAPI, metrics, and management endpoints require authentication.

Do not run credential-guessing loops, do not enumerate identifiers, do not test
third-party APIs, and do not use real customer identifiers or production data.

## Remediation Checklist

| Area | Action |
|------|--------|
| Object authorization | Resolve and authorize each object; scope queries by tenant/owner; return 404 cross-tenant. |
| Function authorization | Deny-by-default route policy; admin routes isolated; policy-as-code with tests. |
| Authentication | OAuth 2.1/OIDC, short-lived tokens, strict `iss`/`aud`, rotation, MFA, managed keys. |
| Input binding | Schema validation, reject unknown fields, DTO allowlists, strict `Content-Type`. |
| Response shaping | Explicit serializers per role; no internal fields in default responses. |
| Limits | Per-identity/IP/tenant rate limits, quotas, pagination and payload caps, timeouts, breakers. |
| SSRF | Identifier-based integration targets, destination allowlist, egress policy, no redirects. |
| gRPC | Reflection disabled in prod, mTLS, metadata validation, method authz, size caps, deadlines. |
| WebSocket | Handshake auth, Origin allowlist, per-message authz, size/rate limits, session expiry. |
| Inventory | Registry, deprecation policy, shadow-API discovery, restricted docs and Actuator. |
| Gateway | Default-deny routing, CORS allowlist, security headers, version header removal. |
| Monitoring | Log authz decisions; alert on failure spikes, enumeration, override headers, egress. |

## Reporting Notes

When documenting a finding, record the route and version, the synthetic account and object
used, the expected versus observed response, and whether data or state changed. State the
root cause as a missing control, propose the checklist fix, and note residual risk. Avoid
live customer data, tokens, or internal hostnames.

## References

- OWASP API Security Top 10 2023: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP REST Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html
- RFC 6749 — OAuth 2.0 Authorization Framework: https://datatracker.ietf.org/doc/html/rfc6749
- RFC 6750 — Bearer Token Usage: https://datatracker.ietf.org/doc/html/rfc6750
- RFC 6455 — The WebSocket Protocol (Section 10, Security): https://datatracker.ietf.org/doc/html/rfc6455#section-10
- gRPC Authentication Guide: https://grpc.io/docs/guides/auth/
