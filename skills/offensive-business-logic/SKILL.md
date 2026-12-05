---
name: offensive-business-logic
description: "Review transactional workflows for logic flaws by modeling state machines and testing price, quantity, coupon, refund, race, idempotency, limit, approval, and tenant-boundary enforcement."
---

# Business Logic Review

Model the intended workflow, then confirm the server enforces every transition, amount, limit, and boundary on its own.

## Use when

- Reviewing checkout, pricing, coupon, refund, payout, subscription, or provisioning flows and their state transitions, approvals, quotas, and entitlements.
- Confirming server-side enforcement against client-tampered fields or replay/refund anomalies.

## Procedure

1. Map the workflow state machine: states, transitions, actors, preconditions, side effects.
2. List transition endpoints with allowed actor, role, tenant, and prior state; write invariants (balance ≥ 0, refund ≤ captured, stock ≥ 0, one coupon per order).
3. Trace value-bearing fields (price, quantity, total, discount, currency, role, tenant_id, limit) to persistence; flag client-supplied ones the server must recompute.
4. Identify transaction boundaries and idempotency coverage around each state change.
5. Confirm approvals, limits, and tenant/role scoping are enforced server-side, not in UI flags.
6. Review velocity and fraud controls; record expected versus observed behavior per check.

## Checks

**State and transitions**

- Reject any `(state, action)` pair absent from an explicit allowlist; return 4xx with no state change.
- Read state from storage, never a request field; disallow skipped or reversed states without an audited adjustment; commit side effects with the transition.

**Price, quantity, currency**

- Recompute price, tax, shipping, discount, and total server-side; ignore client price/total fields.
- Enforce quantity bounds per line and order; reject negatives, zero, or fractions where integer-only.
- Use integer minor units or decimal with one rounding policy; draw currency from an allowlist with server-side FX.

**Coupons and refunds**

- Validate coupon scope, expiry, usage cap, stacking, and eligibility inside the redemption transaction; apply to eligible lines only.
- Cap refunds at captured amount and returned lines, refuse a second refund per line, and match the destination to policy.

```python
with db.transaction(serializable=True):
    obj = orders.get_for_update(order_id)
    authorize(actor, action, obj)              # actor + object + tenant
    target = ALLOWED.get((obj.state, action))
    if target is None: raise Rejected(409)
    apply_side_effects(obj, action); obj.state = target
```

**Races, idempotency, locking**

- Wrap multi-row invariants in row locks or serializable isolation; use compare-and-set updates, where zero rows means another request won.
- Persist idempotency keys with results; replay returns the stored result, while the same key with a new payload is rejected.
- Back invariants with unique constraints and deduplicate consumed events by ID via an outbox.

```sql
UPDATE inventory SET reserved = reserved + :qty
 WHERE sku = :sku AND available - reserved >= :qty;
-- 0 rows affected => lost the race; stop before payment.
```

**Approvals, limits, entitlements**

- Enforce approval thresholds, spending/usage limits, seats, and quotas server-side inside a transaction.
- Require step-up auth for payout changes, large refunds, and role grants; make one-time tokens single-use and bound to action and subject.

**Tenant and role boundaries**

- Filter by tenant in the query (`WHERE id=:id AND tenant_id=:tenant`) so foreign IDs return no row; check object permission on every read and write.
- Derive tenant and role from the session, never request body; ignore input `role`/`tenant_id`, since hidden UI is not a control.

**Fraud and velocity**

- Count signups, coupon redemptions, refunds, and payouts per account, device, instrument, and tenant over rolling windows.
- Route elevated risk to step-up or manual review, with an appeals path.

## Detection signals

| Signal | Log fields | Alert idea |
|--------|------------|------------|
| Invalid transition | object_id, from, to, actor, result | Transition outside the allowlist |
| Refund over baseline | order_id, refund_id, amount, actor | Cumulative refunds above order value |
| Coupon/refund retries | code, cart_id, customer_id, idempotency_key | Many attempts per cart or key reuse |
| Price mismatch | field, submitted, computed, actor | Client value differs from server computation |
| Tenant mismatch | session_tenant, requested_tenant, object_id | Mismatch at the data layer |
| Payout change then withdrawal | beneficiary_id, change_time, amount | Withdrawal inside the cooling-off window |

Standardize: `request_id`, `actor_id`, `actor_role`, `tenant_id`, `object_id`, `action`, `from_state`, `to_state`, `result`, `amount_minor`, `currency`, `idempotency_key`.

## Verify

Use staging, synthetic data, and test accounts you own; confirm rejection without moving value.

1. Record baseline state, balance, and audit entries.
2. Submit a checkout with a wrong total; expect 4xx or a server-computed total and an unchanged stored amount.
3. Add `role` or `tenant_id` to your own request; expect it ignored or rejected with no scope change.
4. Replay a refund or coupon with the same key, then a new key; expect one success, one rejection or replay, and one side effect.
5. Race a limited action with two controlled parallel requests; expect one success and the invariant intact.
6. Re-read the object after each check; a 4xx with changed data is still a finding.

## Remediate

- [ ] Each flow documented as a state machine; unknown transitions return 4xx with no state change.
- [ ] Current state read from storage, never a client field.
- [ ] Object/function authorization on every endpoint; tenant scoping in queries; role and tenant from the session.
- [ ] Totals, tax, shipping, discounts, and currency computed server-side with fixed-point money.
- [ ] Coupon rules validated atomically; refunds bounded by captured amount and returned lines, and idempotent.
- [ ] Value-moving calls persist idempotency keys; same key with a new payload is rejected.
- [ ] State change and side effects commit in one transaction, backed by locks or unique constraints.
- [ ] Approval thresholds, limits, quotas, and seats enforced server-side.
- [ ] One-time tokens single-use and bound; sensitive actions require step-up auth.
- [ ] Velocity and risk rules cover refunds, coupons, payouts, and signups.
- [ ] Transition and value-change events logged with the fields above and alerted on.

## References

- OWASP WSTG — Business Logic Testing (WSTG-BUSL)
- CWE-840: Business Logic Errors
- CWE-362 / CWE-367: race conditions and TOCTOU
