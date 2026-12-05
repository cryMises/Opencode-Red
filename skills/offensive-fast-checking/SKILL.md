---
name: offensive-fast-checking
description: "Time-boxed defensive security review methodology for applications, APIs, and supporting infrastructure. Provides safe, evidence-driven checklists to confirm that authorization, authentication, session management, access control, input handling, file upload, business-logic, API, cloud, browser, AI/LLM, and edge controls exist and behave as designed, using benign verification on systems you own or are authorized to assess. Use when planning or running a rapid security review, a pre-release control assessment, or triage of the highest-risk areas of a codebase or configuration within a fixed time budget."
---

# Rapid Security Review — Safe Checklists for Code and Configuration

This skill is a time-boxed review methodology for defenders: developers, code
reviewers, security engineers, SOC analysts, and authorized assessors. The goal is
to establish, in a fixed number of hours, whether the expected security controls
are present, correctly configured, and observable — and to triage what needs
follow-up. It is a control-verification checklist, not an exploitation guide.

Each item follows the same pattern: **verify the control**, **confirm the expected
behavior**, **record the evidence**. Where a control is missing, capture the
concrete gap and its owner rather than demonstrating impact through an exploit.

## How to Use This Skill

1. Start with **Authorization and Scope**; do not proceed until approval, scope, and
   stop conditions are recorded.
2. Use the sections as a checklist for the system under review, skipping only what
   genuinely does not apply within the time box.
3. Record evidence for each conclusion — configuration, request ID, log line, or code
   reference — and distinguish verified facts from assumptions.
4. When a control is missing, describe the gap and the fix; do not demonstrate impact
   with exploit traffic.
5. Close with the triage and reporting section, and hand off owners, priorities, and
   retest criteria.

## 1. Authorization and Scope

Nothing in this skill is safe to run without written approval and a bounded scope.
Complete this section before any active request.

- [ ] Obtain **written authorization** naming the systems, environments, and time
      window. Verbal approval is not sufficient for an audit trail.
- [ ] Record the **scope**: hosts, domains, API versions, mobile builds, cloud
      accounts, repositories, and explicit exclusions.
- [ ] Agree the **time box** and schedule; state expected durations per workstream.
- [ ] Define **rules of engagement**: allowed request volume, permitted test
      accounts, data handling, and whether production is in scope.
- [ ] Agree **stop conditions** up front — e.g., evidence of active compromise,
      service degradation, or discovery of real customer data — and a named
      contact to notify.
- [ ] Confirm **legal and contractual** obligations (data-protection terms, NDAs,
      provider acceptable-use policies).
- [ ] Confirm **emergency contacts** and an out-of-hours channel.
- [ ] Confirm how evidence will be **stored and destroyed** at engagement end.

| Item | Must be documented | Owner |
| --- | --- | --- |
| Written approval | Yes — signed or ticketed | Requesting party |
| Scope and exclusions | Yes — asset list | Reviewer |
| Time box | Yes — dates and hours | Reviewer |
| Rules of engagement | Yes — volume, accounts | Both |
| Stop conditions | Yes — triggers and contact | Both |

## 2. Preparation

Spend the first block on inventory and access, not on requests. A complete map
saves more time than any single check.

- [ ] Build an **asset and API inventory**: public hosts, internal services,
      gateways, API versions, mobile backends, and third-party integrations.
- [ ] Capture **API contracts** (OpenAPI, GraphQL schema where published, gRPC
      `.proto`) and note where observed traffic diverges from the published spec.
- [ ] Identify the **technology stack** from headers, cookies, error pages, and
      build assets; record versions for later patch review.
- [ ] Draw a **data-flow map**: entry points, trust boundaries, data stores,
      outbound integrations, and where sensitive fields travel.
- [ ] Provision **test accounts for each role** (anonymous, standard user, support,
      admin) in a non-production environment.
- [ ] Confirm whether **staging or pre-production** is available; prefer it for all
      active verification.
- [ ] Set up an **evidence log**: timestamp, request/response summary, account,
      environment, and finding reference for every observation.
- [ ] Record the **edge topology** (CDN, WAF, load balancer, API gateway) so later
      checks test the layer actually serving traffic.

## 3. Authentication

Treat authentication as a set of independent controls; each can fail alone.
Verify design and configuration rather than attempting to defeat them.

### Password and credential policy

- [ ] Confirm a **minimum length** policy and checks against breached-password
      lists; confirm complexity rules are not so strict they encourage reuse.
- [ ] Confirm password **history** and rotation guidance match policy.
- [ ] Confirm passwords are stored with a **memory-hard or adaptive hash**
      (Argon2id, scrypt, bcrypt) with per-user salts — never reversible encryption
      or unsalted fast hashes.
- [ ] Confirm credentials are excluded from logs, analytics, and error output.

### MFA and recovery

- [ ] Confirm **MFA** is available and enforced for privileged roles.
- [ ] Confirm MFA **enrollment cannot be skipped** during onboarding for accounts
      that require it.
- [ ] Confirm the **account-recovery** flow binds reset tokens to the requesting
      user, expires them, is single-use, and does not reveal account existence.
- [ ] Confirm reset links are generated from a **trusted base URL**, not the
      `Host` header.
- [ ] Confirm reset tokens are not leaked through `Referer` or shared links.
- [ ] Confirm **passkeys/WebAuthn** are bound to the origin, verify the challenge
      server-side, and have a documented recovery path.

### Enumeration resistance and rate limiting

- [ ] Confirm login, registration, and recovery return **uniform responses and
      timing** for valid and invalid accounts.
- [ ] Confirm **rate limiting** and **lockout** exist with sensible thresholds and
      a safe unlock path (no permanent denial of service).
- [ ] Confirm there is no **fail-open** path when the auth dependency is
      unavailable.

### Remember-me and token-based login

- [ ] Confirm remember-me tokens are **high-entropy, server-validated, expiring**,
      and bound to the device or session where the design allows.
- [ ] Confirm remember-me tokens can be **revoked** on logout and password change.
- [ ] Confirm API keys are not shipped in client bundles or mobile binaries and
      are scoped, rotatable, and revocable.

### OAuth/OIDC

- [ ] Confirm the flow in use; prefer **Authorization Code with PKCE** for public
      clients.
- [ ] Confirm the **`state`** parameter is present, unpredictable, single-use, and
      validated against the user's session.
- [ ] Confirm **`redirect_uri`** matching is exact against an allowlist; no
      wildcards, path traversal, or subdomain fallbacks.
- [ ] Confirm **PKCE** verifier/challenge are validated for public clients.
- [ ] Confirm tokens are not exposed in URLs or `Referer` headers.
- [ ] Confirm scope requests cannot escalate privileges beyond what the user
      consented to.
- [ ] Confirm token binding (DPoP/mTLS) is validated when advertised.

### JWT validation

- [ ] Confirm the verifier **rejects `alg: none`** and enforces a fixed algorithm
      allowlist.
- [ ] Confirm the **signature is verified** with the correct key type; no path
      where a public key is treated as an HMAC secret.
- [ ] Confirm **`exp`, `nbf`, `iat`, `aud`, `iss`** are all validated with a small
      clock-skew allowance.
- [ ] Confirm **`kid`, `jku`, and `jwk`** values from the token are never trusted
      to select arbitrary keys or URLs; keys resolve only from a local trusted set.
- [ ] Confirm key rotation is supported and retired keys are rejected.
- [ ] Confirm sensitive data is not placed in the payload (it is only encoded).

## 4. Session Management

- [ ] Confirm session identifiers have **sufficient entropy** (at least 128 bits)
      and are generated by a cryptographically secure generator.
- [ ] Confirm cookies set **`Secure`, `HttpOnly`, and an appropriate `SameSite`**
      value; `SameSite=None` only where genuinely required and always with
      `Secure`.
- [ ] Confirm sessions **rotate on login** and on privilege change, and that the
      pre-authentication identifier becomes invalid.
- [ ] Confirm **logout invalidates** the server-side session, not just the cookie.
- [ ] Confirm **idle and absolute timeouts** are enforced server-side.
- [ ] Confirm **session fixation** is prevented: no pre-set identifier survives
      authentication.
- [ ] Confirm **CSRF defenses** on state-changing requests: synchronizer token or
      double-submit, plus `Origin`/`Sec-Fetch-Site` validation.
- [ ] Confirm cookie **`Domain` and `Path`** are as narrow as the application
      allows.
- [ ] Confirm tokens are not accepted from URL query strings.

| Cookie attribute | Expected | Why |
| --- | --- | --- |
| `Secure` | Set on all session cookies | Prevent plaintext transport |
| `HttpOnly` | Set on session cookies | Limit script access |
| `SameSite` | `Lax` or `Strict` by default | Reduce cross-site sends |
| `Domain` | Host-only unless required | Limit scope |
| `Path` | Narrowest practical | Limit scope |

## 5. Access Control

Map the intended role matrix first, then confirm the implementation enforces it at
the server for every object and function.

- [ ] Build a **role-permission matrix** covering every role and every sensitive
      action; confirm the matrix exists in design documents, not only in code.
- [ ] Confirm **object-level authorization**: every read, update, and delete
      checks that the caller owns or is entitled to the specific object.
- [ ] Confirm **function-level authorization**: privileged endpoints enforce role
      checks server-side, independent of whether the UI hides them.
- [ ] Confirm **tenant isolation**: queries scope by tenant at the data layer, not
      by a client-supplied identifier alone.
- [ ] Confirm **mass-assignment allowlists**: only permitted fields bind from
      request bodies; sensitive fields (role, owner, balance) are never bindable.
- [ ] Confirm **BOPLA**: response serializers expose only fields the caller may
      see, including nested and related objects.
- [ ] Confirm **deprecated API versions** are disabled or held to the same
      authorization standard as current versions.
- [ ] Confirm **ID encoding** (Base64, UUID, hashing) is treated as presentation,
      never as an authorization decision.
- [ ] Confirm denied requests return a consistent response that does not leak
      object existence.

## 6. Input Handling Review

Review how untrusted input reaches interpreters, browsers, and network clients.
Confirm the mitigation at each sink.

### Injection into interpreters

- [ ] **SQL**: queries are parameterized; dynamic identifiers come from a fixed
      allowlist, never from input.
- [ ] **NoSQL**: query operators are not constructed from raw request objects;
      input is typed and allowlisted.
- [ ] **OS command**: no shell interpolation of input; use argument-vector APIs.
- [ ] **LDAP, XPath, SOAP**: inputs are escaped or parameterized per the protocol's
      safe API.
- [ ] **XML**: external entity and DTD processing are disabled in every parser.

### Cross-site scripting

- [ ] Confirm **context-aware output encoding** for HTML, attribute, JavaScript,
      CSS, and URL contexts.
- [ ] Confirm a restrictive **Content-Security-Policy** without `unsafe-inline`
      where feasible, and **Trusted Types** where the browser supports it.
- [ ] Confirm rich-text input is sanitized with a maintained allowlist library on
      the server, not only the client.

### Paths, templates, and network fetches

- [ ] Confirm **path traversal** defenses: user input cannot select arbitrary
      filesystem paths; canonicalize and confine to an intended base directory.
- [ ] Confirm **file inclusion** is not driven by user input; includes resolve from
      a fixed set.
- [ ] Confirm **server-side templates** are fixed assets, not user-supplied
      template source.
- [ ] Confirm **SSRF** defenses: outbound requests use destination allowlists,
      block link-local and metadata ranges, and disable unnecessary redirects.
- [ ] Confirm **deserialization** accepts only trusted, typed formats; no native
      object deserialization of untrusted data.

### Request framing and smuggling defenses

- [ ] Confirm **request-smuggling defenses**: the edge **normalizes or rejects
      ambiguous `Content-Length` /
      `Transfer-Encoding`** combinations and duplicate framing headers.
- [ ] Confirm front-end and back-end agree on framing rules; reject requests that
      differ.
- [ ] Confirm **HTTP/2 and HTTP/3** limits: stream concurrency, header size, and
      reset handling are bounded.
- [ ] Confirm **request timeouts and body-size limits** are set at the edge.

## 7. File Uploads

- [ ] Confirm a **type allowlist** enforced server-side; the client-supplied
      `Content-Type` and filename are not trusted.
- [ ] Confirm **content is validated by decoding**, not only by extension or
      declared MIME type.
- [ ] Confirm images and documents are **re-encoded** through a trusted library
      before storage or delivery.
- [ ] Confirm files are stored **outside the web root** or in object storage with
      no execute permission.
- [ ] Confirm stored files are served with a **non-executable content type** and
      `Content-Disposition` where appropriate.
- [ ] Confirm **size limits** and per-user quotas.
- [ ] Confirm **archive extraction** defends against path traversal, symlinks, and
      decompression bombs.
- [ ] Confirm **parser isolation**: image, PDF, and document converters run in a
      sandbox with resource limits.
- [ ] Confirm uploaded content is **scanned** before it is made available to other
      users.
- [ ] Confirm **post-upload processing** (thumbnailing, OCR, conversion) runs with
      least privilege and cannot reach internal services.

## 8. Business Logic

- [ ] Confirm **validation runs server-side**; client-side checks are convenience
      only.
- [ ] Confirm multi-step processes enforce a **state machine**: steps cannot be
      skipped, reordered, or replayed out of sequence.
- [ ] Confirm **idempotency** for payment and order APIs; replays do not create
      duplicate effects.
- [ ] Confirm **transaction and velocity limits** per account and per instrument.
- [ ] Confirm **coupon, refund, and credit** controls: eligibility is checked
      server-side and cannot be combined beyond policy.
- [ ] Confirm **race-condition defenses**: row locks, conditional updates, or
      unique constraints protect balance and inventory changes.
- [ ] Confirm **trust boundaries**: prices, totals, and roles are recomputed on the
      server, never accepted from the client.

## 9. API Security

### General

- [ ] Confirm **schema validation** rejects unknown or malformed fields.
- [ ] Confirm **authorization on every endpoint**, including batch and bulk
      operations.
- [ ] Confirm **rate limits and quotas** per token, per user, and per IP as
      appropriate.
- [ ] Confirm **pagination caps** and maximum page size.
- [ ] Confirm **API inventory** is complete; beta, internal, and deprecated
      versions are documented and access-controlled.
- [ ] Confirm error responses do not disclose stack traces, queries, or internal
      identifiers.

### GraphQL

- [ ] Confirm the **introspection policy** is deliberate: enabled only where
      intended, disabled in production unless required.
- [ ] Confirm **query depth and complexity limits** are enforced.
- [ ] Confirm **batching and alias limits** prevent amplified queries.
- [ ] Confirm **field-level authorization**, including nested resolvers.
- [ ] Confirm persisted or signed queries where the client model allows.

### WebSocket, gRPC, and SSE

- [ ] Confirm WebSocket **authentication at connection** and authorization per
      message; validate `Origin` on the handshake.
- [ ] Confirm WebSocket **message size, rate, and connection limits**.
- [ ] Confirm **gRPC reflection is disabled in production** unless explicitly
      needed, and method-level authorization is enforced.
- [ ] Confirm **SSE endpoints require authentication** and scope events to the
      authenticated user.

## 10. Infrastructure and Cloud

- [ ] Confirm **storage buckets and blobs** are private by default; public access
      is a documented exception.
- [ ] Confirm **IAM follows least privilege**: no wildcard actions or resources on
      workloads that do not need them.
- [ ] Confirm **instance metadata** is hardened: IMDSv2 enforced or metadata
      access disabled where unused.
- [ ] Confirm **network segmentation**: databases and internal services are not
      reachable from the public internet.
- [ ] Confirm **secrets** live in a managed secret store, not in environment
      variables, images, or repositories.
- [ ] Confirm **dangling DNS** records do not point at unclaimed cloud resources.
- [ ] Confirm **shared-infrastructure segregation**: tenants cannot reach each
      other's data, processes, or network namespaces on shared hosting or
      multi-tenant platforms.
- [ ] Confirm **virtual-host configuration** does not expose default sites,
      directory listings, or cross-tenant content.
- [ ] Confirm **default and vendor accounts** are disabled or have unique
      credentials.
- [ ] Confirm **web servers, runtimes, and frameworks** are on supported versions
      with a documented patch cadence.

### Containers and Kubernetes

- [ ] Confirm **RBAC** grants the minimum required permissions; default service
      accounts are not over-privileged.
- [ ] Confirm **Pod Security Standards** (restricted where possible) are enforced.
- [ ] Confirm **network policies** segment namespaces and workloads.
- [ ] Confirm pods cannot run **privileged**, mount **`hostPath`**, use
      **`hostNetwork`**, or access the container runtime socket.
- [ ] Confirm **image provenance**: images are pinned by digest and pulled from a
      trusted registry.
- [ ] Confirm an **admission controller** (OPA/Gatekeeper/Kyverno) enforces policy.
- [ ] Confirm the **Kubernetes API, kubelet, and etcd** are not exposed publicly.

### Cloud platform specifics

| Platform | Control to verify |
| --- | --- |
| AWS | IMDSv2 enforced; IRSA for pod credentials; no anonymous S3 policies; Lambda secrets in a secret store |
| Azure | Managed Identity scoped narrowly; Key Vault purge protection on; storage keys rotated; anonymous Functions disabled |
| GCP | Workload Identity enforced; no default compute service account with Editor; uniform bucket-level access on |

## 11. Browser and Platform

- [ ] Confirm **security headers**: `Content-Security-Policy`,
      `Strict-Transport-Security`, `X-Content-Type-Options`, and a referrer policy.
- [ ] Confirm **frame protection** via CSP `frame-ancestors` (and
      `X-Frame-Options` for legacy clients).
- [ ] Confirm **Subresource Integrity** on third-party scripts and styles.
- [ ] Confirm **service worker scope** is as narrow as possible and cache contents
      are not user-specific in shared caches.
- [ ] Confirm **cache-poisoning defenses**: caches key on the correct headers and
      do not store responses influenced by unkeyed input.
- [ ] Confirm **PWA** updates cannot be pinned to a stale, vulnerable service
      worker.
- [ ] Confirm sensitive data is not placed in URLs, autocomplete fields, or
      long-lived local storage.

## 12. AI/LLM Integration Review (Defensive)

- [ ] Confirm **prompt-injection resistance** by design: untrusted content is
      clearly delimited and the model is not trusted to enforce policy.
- [ ] Confirm **system-prompt confidentiality** is treated as best-effort, and no
      secret is placed in the system prompt.
- [ ] Confirm **model output is treated as untrusted**: encoded before rendering,
      validated before use in downstream calls.
- [ ] Confirm **tool use is authorized**: each tool call is checked against the
      requesting user's permissions, not the model's.
- [ ] Confirm **RAG documents are trusted sources**: ingestion is access-controlled
      and provenance is tracked.
- [ ] Confirm **token, rate, and cost limits** per user and per tenant.
- [ ] Confirm **logging and human review** for high-impact actions, with an audit
      trail of prompts, tool calls, and outputs.

## 13. WAF/Edge Verification

Confirm the edge behaves as intended using **benign marker requests on staging**.
Do not attempt evasion, and do not probe third-party infrastructure.

- [ ] Confirm managed and custom rules are in **blocking mode** where policy
      requires it, not silently in monitor-only mode.
- [ ] Confirm the **origin is not directly reachable** from the internet; only the
      edge should reach it.
- [ ] Confirm **logging and alerting** are enabled for blocked and allowed
      anomalous traffic.
- [ ] Confirm a **canary rule** fires for a known-benign marker request, proving
      the pipeline works end to end.
- [ ] Confirm **rate-limit and bot rules** apply to authentication and sensitive
      endpoints.
- [ ] Confirm **TLS configuration** at the edge meets current guidance (modern
      protocols, valid certificates, HSTS).

## 14. Triage and Reporting

Not every observation is a finding. Classify with evidence and an owner.

- [ ] Assign **severity** using a consistent scale (CVSS or the organization's
      rubric) and state the affected asset and preconditions.
- [ ] Attach **evidence**: request/response summary, log excerpt, configuration
      snippet, and the account and environment used.
- [ ] Record **false-positive handling**: what was tested, why it did not
      reproduce, and what would change the conclusion.
- [ ] Assign a **remediation owner** and target date for each confirmed gap.
- [ ] Note **compensating controls** already in place.
- [ ] Schedule a **retest** and define the pass condition.

| Severity | Meaning | Typical response |
| --- | --- | --- |
| Critical | Direct compromise of sensitive data or admin control | Immediate |
| High | Significant control gap with clear impact | Within days |
| Medium | Control gap requiring preconditions | Within sprint |
| Low | Hardening or defense-in-depth gap | Backlog |
| Info | Observation without direct impact | Track only |

## 15. First 60 Minutes

A compact order of work for a time-boxed review. Adjust to the engagement.

- [ ] **0–10 min** — Confirm authorization, scope, time box, and stop conditions.
- [ ] **10–20 min** — Inventory assets and APIs; identify the edge and stack.
- [ ] **20–30 min** — Provision test accounts per role; open the evidence log.
- [ ] **30–40 min** — Review authentication and session configuration.
- [ ] **40–50 min** — Review the role matrix and object/function authorization.
- [ ] **50–60 min** — Sample the highest-risk input sinks and file-upload paths;
      record what needs deeper review.

Close the hour by ranking the top three risks and confirming the retest plan.

## References

- OWASP Application Security Verification Standard (ASVS).
- OWASP Web Security Testing Guide (WSTG) — used here for control coverage, not
  exploitation.
- OWASP API Security Top 10.
- OWASP Top 10.
- CWE/SANS Top 25.
- NIST SP 800-63B (digital identity) and SP 800-53 (security controls).
- CIS Benchmarks for cloud platforms and Kubernetes.
- Vendor documentation for the frameworks and cloud services in scope.
