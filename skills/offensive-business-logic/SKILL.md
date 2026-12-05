---
name: offensive-business-logic
description: "Defensive design, code review, and authorized verification of business-logic controls in web, mobile, and API systems. Covers state-machine modeling and server-side transition enforcement, object- and function-level authorization, tenant scoping, role models, transaction integrity for price/quantity/tax/shipping/currency, coupon and refund rules, payout controls, concurrency and idempotency, one-time tokens and step-up authentication, quota and trial eligibility, and fraud/velocity monitoring. Use when reviewing or building transactional, marketplace, fintech, e-commerce, or SaaS workflows where the gap between intended and implemented process creates financial or integrity risk, and when confirming controls with test accounts in staging."
---

# Business Logic Security — Authorization, Workflow Integrity, and Fraud Controls

Business logic defects live in the gap between the process the business intends and the process the code actually enforces. Unlike injection or memory-safety flaws, they are not the product of a malformed input reaching a dangerous sink. They arise when a well-formed request is accepted in a state, by an actor, or in an amount the designer never intended. Static scanners and generic fuzzers rarely find them, because the request is syntactically valid and the endpoint is often a legitimate one.

This skill is written for the people who design, review, and defend those systems: application developers, security engineers, code reviewers, SOC analysts, and authorized assessors. It describes how to model, enforce, verify, and monitor business rules. It does not describe how to defraud a live system, and every verification step assumes written authorization and test accounts you own.

## Authorization and Scope

Business-logic testing touches money, inventory, entitlements, and other tenants' data, so the authorization bar is higher than for most assessment types.

- **Written authorization.** Obtain a signed authorization letter or statement of work naming the systems, environments, accounts, workflows, and time window. Verbal approval is insufficient for anything that can move value or change state.
- **Prefer non-production.** Verify controls in staging or a dedicated test tenant with synthetic data. If production is unavoidable, restrict to read-only inspection or to transactions fully reversed by a documented cleanup procedure.
- **Rules of engagement.** Agree in advance on permitted actions: no real payments, no live payouts, no interference with other customers, no denial of service, no automated volume that could trip fraud systems or affect shared infrastructure. Name escalation contacts on both sides.
- **Test identities.** Use accounts you control and can attribute. Never use another customer's account, session, or identifiers, and never substitute a real tenant ID even to "prove" a boundary issue.
- **Data handling.** Classify, encrypt, and minimize any evidence containing personal or payment data. Do not retain full card numbers or bank details; use the processor's sandbox tokens.
- **Stop and notify.** If you encounter another tenant's data, an active third-party intrusion, or an unexpected movement of real funds, stop, preserve evidence, and notify the engagement lead and client immediately. Do not continue exploring and do not attempt remediation without approval.
- **Legal and regulatory context.** Confirm applicable law and contractual obligations, including payments rules where card data or money movement is involved.

Record scope changes and their approval in the engagement log. Findings must stay within what was authorized.

## Why This Matters

A logic flaw is a mismatch between policy and enforcement. The intended workflow may require payment before fulfillment, one coupon per order, and a refund no larger than the captured amount. The implemented workflow may enforce those rules only in the browser, only on one code path, or only under a benign request ordering. The result is not a crash or a strange error; it is a valid-looking transaction that transfers value, grants an entitlement, or corrupts a ledger.

Three properties make this class expensive:

- **Scanners cannot see intent.** A tool can tell you an endpoint accepts a numeric field. It cannot tell you whether that field should have been accepted, or whether the value should have been derived server-side. Determining that requires a model of the business process.
- **Impact is often direct.** Price manipulation, duplicate refunds, coupon stacking, and tenant-boundary errors map to money, inventory, or data disclosure rather than to a technical primitive.
- **Fixes are structural.** Input validation at the edge does not fix a missing state check. The durable fix is a server-side policy layer that owns state transitions and computes value, backed by an audit trail.

## Defensive State-Machine Modeling

Treat every multi-step business process as a state machine and make the server the only authority over it. This is the single most effective defense against workflow abuse.

### Enumerate the model

For each flow, write down five things before touching code:

1. **States** — the discrete conditions an object can be in.
2. **Transitions** — the events or API actions that move an object between states.
3. **Actors** — which role, service, or system may trigger each transition.
4. **Preconditions** — what must already be true (payment captured, inventory reserved, fraud review passed).
5. **Side effects** — ledger entries, inventory changes, emails, webhooks, entitlement grants.

A transition that is not in the model must be rejected. Deny by default: the allowed set is explicit, and anything else is a 4xx with no state change.

### Order lifecycle example

The table below is a reference model for an order. The controls column is the important part: each transition carries its own authorization, precondition, and idempotency requirements.

| From | To | Trigger | Actor | Preconditions | Server-side controls | Side effects |
|------|----|---------|-------|---------------|----------------------|--------------|
| cart | pending_payment | Checkout initiated | Customer | Cart non-empty; items and prices re-resolved | Recompute totals from catalog; lock price snapshot; create payment intent | Reservation held; `order.checkout_started` |
| pending_payment | paid | Payment provider webhook | Payment service | Signature valid; amount and currency match intent; not already paid | Verify webhook signature; match intent ID; apply idempotency key | Capture recorded; `payment.captured` |
| pending_payment | cancelled | Timeout or customer cancel | System / customer | Reservation expired or cancel requested | Release reservation atomically; refuse cancel if already paid | Inventory released; `order.cancelled` |
| paid | fulfilled | Fulfillment action | Staff or fulfillment service | Payment captured; fraud review passed; items reserved | Re-check paid state; require fulfillment role; decrement reserved stock | Shipment created; `order.fulfilled` |
| fulfilled | refunded | Refund issued | Staff or refund service | Refund ≤ captured amount; returned items verified; within window | Compute refund per returned line; enforce cap; step-up for manual override | Ledger reversal; restock; `refund.issued` |
| paid | refunded | Refund before fulfillment | Staff or refund service | Refund ≤ captured amount; fraud review passed | Same cap and per-line calculation; idempotent refund key | Ledger reversal; `refund.issued` |

### Enforce transitions server-side

Never derive the current state from a client-supplied field, and never let the client choose the next state directly. The server loads the persisted state, checks the requested action against the allowed transition set, and applies the change and its side effects in one transaction.

```python
# Pseudocode: a guarded transition, deny-by-default
ALLOWED = {
    ("cart", "checkout"): "pending_payment",
    ("pending_payment", "capture"): "paid",
    ("paid", "fulfill"): "fulfilled",
    ("paid", "refund"): "refunded",
    ("fulfilled", "refund"): "refunded",
}

def transition(order_id, action, actor, request):
    with db.transaction(serializable=True):
        order = orders.get_for_update(order_id)
        authorize(actor, action, order)              # actor + object level
        target = ALLOWED.get((order.state, action))
        if target is None:
            raise Rejected(409, "invalid transition")
        check_preconditions(order, action, request)  # payment, stock, limits
        apply_side_effects(order, action)            # ledger, inventory, events
        order.state = target
        audit.write(actor, order_id, action, target, request.idempotency_key)
    return order
```

Guards to keep in mind:

- **No skipped states.** `cart` cannot become `fulfilled`; the transition map simply has no such edge.
- **No unexpected reversals.** A fulfilled order does not return to an editable state. Edits happen through explicit, audited adjustment records, not by rewinding status.
- **No duplicate side effects.** The transition and its ledger entry commit together; a retry either reuses the same result or is rejected.
- **No cross-role invocation.** `authorize` runs before any state change and covers both the actor's permission and the object's tenant.
- **Audit every attempt.** Record accepted and rejected transitions with actor, object, prior state, requested action, and correlation ID.

## Authorization at Every Layer

Most logic failures that look like workflow bugs are actually authorization bugs: the transition exists and is correct, but the wrong actor can invoke it, or the wrong object is returned.

- **Object-level authorization.** Every read and write resolves the object, then checks that the caller may act on *that* object. Do not rely on an ID being hard to guess. Fetch by `(object_id, tenant_id)` in the query itself so a foreign ID returns no row.
- **Function-level authorization.** Every endpoint and every privileged method checks the caller's permission independently of the UI. Hiding a button, a route, or a menu item is presentation, not control.
- **Tenant scoping.** Carry tenant identity in the authenticated session or token, never in a request body or query parameter that the client can set. Apply the scope in a shared data-access layer so individual handlers cannot forget it.
- **Role models.** Define roles and permissions explicitly (RBAC) and, where context matters, attributes and relationships (ABAC/ReBAC). Make the permission set the source of truth and test it directly.
- **No trust in hidden fields.** Any field the client can send may be manipulated. Fields that describe authority, ownership, price, balance, or entitlement must be ignored on input and derived on the server.
- **Centralized policy enforcement.** Put decisions behind a policy decision point and enforce them at a policy enforcement point in the request path, rather than scattering `if role ==` checks across handlers. Central enforcement is auditable and testable.

```python
# Enforce scope in the query, then check the action
def get_invoice(invoice_id, principal):
    invoice = db.one(
        "SELECT * FROM invoices WHERE id = :id AND tenant_id = :tenant",
        {"id": invoice_id, "tenant": principal.tenant_id},
    )
    if invoice is None:
        raise NotFound()                       # do not reveal existence
    if not policy.allow(principal, "invoice:read", invoice):
        raise Forbidden()
    return invoice
```

## Transaction Integrity

Money and inventory must be computed and constrained on the server. The client may express intent — which product, how many, which coupon — but it must not supply the resulting amounts.

- **Recompute totals server-side.** Resolve unit price from the catalog at checkout, apply tax and shipping rules from server-side configuration, and compute the grand total. Ignore client-supplied `price`, `subtotal`, `tax`, `shipping`, `discount`, and `total` values entirely.
- **Use fixed-point or decimal money.** Avoid binary floating point for currency. Store amounts as integer minor units or a decimal type, round explicitly with a documented policy, and keep the same representation end to end.
- **Constrain currency.** Accept currency from an allowlist, bind the charge to the currency of the established price, and perform foreign-exchange conversion server-side with a versioned rate. Never let a request pick an arbitrary currency for a fixed amount.
- **Make coupon rules atomic.** A coupon has a scope, an expiry, a usage limit, a stacking policy, and an eligible-customer rule. Validate all of them inside the same transaction that records redemption, so two concurrent requests cannot both consume the last use. Apply coupons to eligible line items only, and reject codes that do not match exactly under the documented normalization.
- **Bound refunds by captured value and returned goods.** Compute the maximum refund from the captured payment and the items actually returned, per line. Refuse amounts above the cap and refuse a second refund for the same line. Reconcile the refund method with policy; do not allow a refund to an arbitrary destination.
- **Control payout and beneficiary changes.** Changing a bank account, wallet, or payout destination is a high-risk event. Require step-up authentication, notify the account owner out of band, and apply a cooling-off period before funds can be withdrawn to the new destination. Rate-limit and review repeated changes.

```python
# Pseudocode: authoritative checkout total
def price_cart(cart, customer, coupon_code=None):
    lines = [resolve_line(item, customer) for item in cart.items]
    subtotal = sum(line.unit_price_minor * line.qty for line in lines)
    discount = apply_coupon(lines, coupon_code, customer) if coupon_code else 0
    tax = tax_engine.compute(lines, customer.address, subtotal - discount)
    shipping = shipping_engine.compute(lines, customer.address)
    total = subtotal - discount + tax + shipping
    assert total >= 0
    return Total(subtotal, discount, tax, shipping, total, currency=cart.currency)
```

## Concurrency and Idempotency

Many logic defects only appear when two valid requests overlap. Design for concurrency rather than assuming requests arrive one at a time.

- **Unique constraints as the last line.** A database uniqueness rule on `(customer_id, coupon_id, order_id)` or on an idempotency key is a reliable guard even when application logic is imperfect. Let the constraint reject the duplicate.
- **Atomic compare-and-set.** Update state with a conditional write that includes the expected prior state, for example `UPDATE orders SET state='paid' WHERE id=:id AND state='pending_payment'`. If zero rows change, another request won the race.
- **Row locks or serializable transactions.** For multi-row invariants such as balance and inventory, lock the relevant rows (`SELECT ... FOR UPDATE`) or use a serializable isolation level, and keep the transaction short.
- **Idempotency keys.** Payments, refunds, and other value-moving calls accept a client-generated key, persist it with the result, and return the stored result on replay. Reject the same key used with a different payload.
- **Exactly-once side effects.** Perform the state change and its ledger or inventory effect in one transaction. Publish events through an outbox so downstream consumers can deduplicate.
- **Queue deduplication.** Consumers of payment and fulfillment events must tolerate redelivery. Key each handler on the event ID, record processed IDs, and make handlers idempotent.

```sql
-- Atomic claim of the last available unit
UPDATE inventory
   SET reserved = reserved + :qty
 WHERE sku = :sku
   AND available - reserved >= :qty;
-- If affected rows = 0, the reservation failed; do not proceed to payment.
```

The defensive question is not "how do I send many requests at once" but "does every invariant survive concurrent execution?" Test that by reasoning about the transaction boundaries and by running controlled parallel requests against your own staging environment.

## Workflow Abuse Prevention

- **One-time tokens.** Password resets, email verification, invitations, and payment confirmations use single-use, expiring, high-entropy tokens bound to the intended action and subject. Mark them used in the same transaction that performs the action.
- **Step-up authentication.** Sensitive transitions — payout changes, large refunds, role grants, credential changes — require a fresh authentication or second factor, not merely a valid long-lived session.
- **Server-side session state.** Track workflow progress on the server keyed to the session and object. Do not accept a client claim that a step was completed.
- **Replay protection.** Bind requests to a nonce or idempotency key and reject reuse. For signed requests, include a timestamp and a short validity window.
- **Invitation and seat limits.** Enforce seat counts and invitation quotas at acceptance time, inside a transaction, against the tenant's plan. Expire unused invitations.
- **Trial eligibility.** Decide eligibility server-side from durable account and payment signals, not from client-supplied flags. Record the decision and its inputs.
- **Quota accounting.** Increment and check usage atomically. A plan change must not silently reset or duplicate quota; reconcile entitlements against the subscription record rather than caching them indefinitely.

## Fraud and Anti-Automation Controls

These controls exist to detect abuse and support a proportionate response. Tune them to your own risk tolerance and review their effect on legitimate customers.

- **Velocity rules.** Count events per account, per device, per payment instrument, and per tenant over rolling windows. Apply them to logins, signups, coupon redemption, refunds, payouts, and invitation sends. Key on more than one dimension; a single per-IP counter is easy to saturate legitimately and easy to miss.
- **Risk scoring.** Combine signals — account age, device history, geography, transaction pattern, velocity — into a score with documented thresholds. Route high scores to step-up or manual review rather than silently blocking.
- **Device intelligence.** Use device and session signals to recognize returning trusted devices and to flag sudden changes. Treat these signals as inputs to risk, not as authentication on their own.
- **Step-up challenges.** When risk rises, require a second factor or a verified contact before completing the action. Make the challenge proportional to the value at stake.
- **Manual review thresholds.** Define value and risk bands that require human approval, with a queue, SLA, and documented decision rationale. Keep an appeals path for legitimate customers.
- **Anomaly alerting.** Alert on refund, coupon, and payout patterns that deviate from baseline, and route alerts to a team that can act.

## Detection and Monitoring

Logic abuse often leaves a trail in application and audit logs even when no signature fires. Emit structured events for state transitions and value-changing actions, and alert on the patterns below.

| Signal | What to log | Alert idea |
|--------|-------------|------------|
| Unusual state transition | `order_id`, `from_state`, `to_state`, `actor_id`, `actor_role`, `request_id`, `result` | Transition not in the allowed map; repeated rejected transitions by one actor |
| Repeated refunds | `order_id`, `refund_id`, `amount`, `currency`, `line_items`, `actor_id`, `approval_id` | Refund count or cumulative amount above order baseline; same actor, many orders |
| Coupon stacking attempts | `coupon_code`, `cart_id`, `customer_id`, `result`, `reason` | Multiple distinct codes applied to one cart; rapid retries after rejection |
| Price-field tampering | `field_name`, `submitted_value`, `server_value`, `endpoint`, `actor_id` | Client-supplied price or total differs from server computation |
| Tenant-ID mismatch | `principal_tenant`, `requested_tenant`, `object_id`, `endpoint`, `result` | Any mismatch between session tenant and requested object tenant |
| Parallel duplicate requests | `idempotency_key`, `endpoint`, `count`, `window_ms`, `actor_id` | Same key or same action repeated within a short window |
| Payout change then withdrawal | `beneficiary_id`, `change_time`, `withdrawal_time`, `amount`, `actor_id` | Withdrawal to a recently changed destination inside the cooling-off window |
| Trial/referral abuse | `account_id`, `signup_signals`, `device_id`, `payment_instrument`, `eligibility` | Clusters of accounts sharing devices or instruments; eligibility overrides |

Log fields to standardize across services:

- `event_type`, `timestamp` (UTC, RFC 3339), `request_id`, `trace_id`, `session_id`
- `actor_id`, `actor_role`, `tenant_id`, `object_type`, `object_id`
- `action`, `from_state`, `to_state`, `result`, `reason_code`
- `amount_minor`, `currency`, `idempotency_key`
- `source_ip`, `user_agent`, `device_id` (where lawful and disclosed)

Send these events to a central, append-only store. Retain them per policy, restrict access, and protect them from modification. Correlate application logs with payment-processor and identity-provider logs so a value movement can be reconstructed end to end.

## Safe Verification

Verify controls with test accounts you own, in staging, using synthetic data. The goal is to confirm that the server rejects invalid requests and leaves state unchanged — not to obtain value.

1. **Establish a baseline.** Record the object's state, balance, and audit entries before each check.
2. **Submit a client-supplied price or total.** Send a checkout request with a modified amount field. Expect a 4xx or a server-computed total that ignores the field, and confirm the stored order matches the authoritative calculation.
3. **Attempt a role or tenant field in a payload.** Include an unexpected `role` or `tenant_id` on your own account request. Expect it to be ignored or rejected, and confirm no privilege or scope change.
4. **Repeat a one-time action.** Submit the same refund, coupon redemption, or invitation acceptance twice with the same idempotency key, then with a new key. Expect one success and one rejection or replay of the original result, with exactly one side effect.
5. **Race a limited action.** Issue two controlled parallel requests against your test object. Expect one to succeed and one to fail, and confirm the invariant holds.
6. **Assert state.** After every check, read the object back and compare against the expected state. A 4xx with a changed record is still a finding.

```python
# Pseudocode: benign control check against a staging host you own
base = "https://app.example.test"
before = get_order(base, order_id, token)

r = post(f"{base}/api/checkout", token, {
    "cart_id": cart_id,
    "total": 1,            # deliberately wrong; server must ignore
})
assert r.status in (400, 409, 422) or r.json["total"] == server_total(cart_id)
after = get_order(base, order_id, token)
assert after["total"] == before["total"] or after["state"] == before["state"]

r2 = post(f"{base}/api/orders/{order_id}/refund", token,
           {"amount": small_amount}, key=f"check-{run_id}")
r3 = post(f"{base}/api/orders/{order_id}/refund", token,
           {"amount": small_amount}, key=f"check-{run_id}")
assert (r2.status < 300) != (r3.status < 300)   # exactly one accepted
assert count_refunds(order_id) == 1
```

Record each result as expected-versus-observed behavior. Do not test against real customers, real payment instruments, or production balances. Do not attempt to monetize any weakness; report it through the authorized channel.

## Remediation Checklist

- [ ] Every multi-step flow has a documented state machine with states, transitions, actors, preconditions, and side effects.
- [ ] Transitions are validated server-side against an explicit allowlist; unknown transitions return 4xx with no state change.
- [ ] Current state is read from persisted storage, never from a client field.
- [ ] Every read and write enforces object-level authorization and filters by tenant in the query.
- [ ] Every privileged function enforces permission independent of the UI.
- [ ] Role, tenant, price, balance, and entitlement fields are ignored on input and derived on the server.
- [ ] Policy decisions are centralized and enforced at a single request-path checkpoint.
- [ ] Checkout totals, tax, shipping, discounts, and currency are computed server-side.
- [ ] Money uses fixed-point or decimal types with a documented rounding policy.
- [ ] Currency is drawn from an allowlist and FX is applied server-side with a versioned rate.
- [ ] Coupon scope, expiry, usage limit, and stacking policy are enforced in one transaction.
- [ ] Refunds are bounded by captured amount and returned line items, and are idempotent.
- [ ] Payout or beneficiary changes require step-up authentication, notification, and a cooling-off period.
- [ ] Value-moving operations accept idempotency keys and persist results.
- [ ] State changes and side effects commit in one transaction; events use an outbox.
- [ ] Critical invariants are backed by unique constraints, row locks, or serializable transactions.
- [ ] One-time tokens are single-use, expiring, and bound to the action and subject.
- [ ] Sensitive transitions require fresh authentication.
- [ ] Seat, invitation, trial, and quota rules are enforced atomically on the server.
- [ ] Velocity, risk, and anomaly rules cover refunds, coupons, payouts, and signups.
- [ ] State-transition and value-change events are logged with the fields above and alerted on.
- [ ] Audit logs are append-only, access-controlled, and retained per policy.

## Reporting Notes

When documenting a logic finding, show the intended flow and the enforced flow side by side, state the preconditions, and describe the observed server behavior with a minimal, non-destructive reproduction using test accounts. Quantify the potential impact conservatively — affected value per event and the conditions required to repeat it — and recommend the structural fix: a guarded transition, a server-computed total, or a scoped query. Note the detection opportunities so the blue team can watch for the pattern.

## References

- OWASP Web Security Testing Guide, WSTG-BUSL — Business Logic Testing
- OWASP Application Security Verification Standard (ASVS) — authorization, session, and business-logic requirements
- OWASP Top 10 — Broken Access Control; Software and Data Integrity Failures
- CWE-840: Business Logic Errors
- CWE-862: Missing Authorization
- CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition
- CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization
- CWE-639: Authorization Bypass Through User-Controlled Key
- CWE-602: Client-Side Enforcement of Server-Side Security
- PCI DSS — requirements for payment data handling and change management where card payments apply
- NIST SP 800-63B — authentication and step-up assurance guidance
