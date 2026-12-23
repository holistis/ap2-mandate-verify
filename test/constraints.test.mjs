import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  merchantMatches,
  evaluateAmountRange,
  evaluateAllowedPayees,
  evaluateBudget,
  evaluateAgentRecurrence,
  checkPaymentConstraints,
} from '../src/constraints.mjs'

test('merchantMatches: matches by id first, ignores name/website once id is present', () => {
  assert.ok(merchantMatches({ id: 'm1', name: 'A' }, { id: 'm1', name: 'B' }))
  assert.ok(!merchantMatches({ id: 'm1' }, { id: 'm2' }))
})

test('merchantMatches: falls back to name+website only when neither side has an id', () => {
  assert.ok(merchantMatches({ name: 'Acme', website: 'https://acme.example' }, { name: 'Acme', website: 'https://acme.example' }))
  assert.ok(!merchantMatches({ name: 'Acme', website: 'https://acme.example' }, { name: 'Acme', website: 'https://other.example' }))
})

test('evaluateAmountRange: flags currency mismatch, below-minimum, and above-maximum independently', () => {
  const c = { type: 'payment.amount_range', currency: 'USD', min: 100, max: 1000 }
  assert.deepEqual(evaluateAmountRange(c, { payment_amount: { amount: 500, currency: 'USD' } }), [])
  assert.equal(evaluateAmountRange(c, { payment_amount: { amount: 500, currency: 'EUR' } }).length, 1)
  assert.equal(evaluateAmountRange(c, { payment_amount: { amount: 50, currency: 'USD' } }).length, 1)
  assert.equal(evaluateAmountRange(c, { payment_amount: { amount: 5000, currency: 'USD' } }).length, 1)
})

test('evaluateAllowedPayees: rejects a payee not in the allowed list', () => {
  const c = { type: 'payment.allowed_payees', allowed: [{ id: 'm1', name: 'Demo' }] }
  assert.deepEqual(evaluateAllowedPayees(c, { payee: { id: 'm1', name: 'Demo' } }), [])
  assert.equal(evaluateAllowedPayees(c, { payee: { id: 'm2', name: 'Other' } }).length, 1)
})

test('evaluateBudget: cumulative, in cents, currency-checked', () => {
  const c = { type: 'payment.budget', currency: 'USD', max: 300 }
  assert.deepEqual(evaluateBudget(c, { payment_amount: { amount: 10000, currency: 'USD' } }, 19900), [])
  assert.equal(evaluateBudget(c, { payment_amount: { amount: 15000, currency: 'USD' } }, 19900).length, 1)
  assert.equal(evaluateBudget(c, { payment_amount: { amount: 100, currency: 'EUR' } }, 0).length, 1)
})

test('evaluateAgentRecurrence: reports a gap, not a silent pass, when no prior-execution count is available', () => {
  const r = evaluateAgentRecurrence({ max_occurrences: 3 }, null)
  assert.deepEqual(r.violations, [])
  assert.match(r.gap, /no prior-execution count/)
})

test('evaluateAgentRecurrence: violates once the count is known and at the limit', () => {
  const ok = evaluateAgentRecurrence({ max_occurrences: 3 }, 2)
  assert.deepEqual(ok.violations, [])
  const bad = evaluateAgentRecurrence({ max_occurrences: 3 }, 3)
  assert.equal(bad.violations.length, 1)
})

test('checkPaymentConstraints: agent_recurrence without amount_range or budget is itself a violation', () => {
  const openMandate = { constraints: [{ type: 'payment.agent_recurrence', max_occurrences: 5 }] }
  const { violations } = checkPaymentConstraints(openMandate, { payment_amount: { amount: 100, currency: 'USD' }, payee: {} }, { priorSpendCents: 0, priorExecutionCount: 0 })
  assert.ok(violations.some((v) => v.includes('amount_range')))
  assert.ok(violations.some((v) => v.includes('budget')))
})

test('checkPaymentConstraints: an unrecognized constraint type is reported as a gap, never silently skipped', () => {
  const openMandate = { constraints: [{ type: 'payment.some_future_constraint' }] }
  const { violations, gaps } = checkPaymentConstraints(openMandate, { payment_amount: { amount: 100, currency: 'USD' }, payee: {} }, { priorSpendCents: 0, priorExecutionCount: 0 })
  assert.deepEqual(violations, [])
  assert.equal(gaps.length, 1)
})
