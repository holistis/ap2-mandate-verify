// Known-answer vectors: the 19 bundles AMEP and AER-1 already published and cross-checked
// against each other (packages/conformance/test/fixtures/ap2 in github.com/stafordtituss/amep,
// SHA-256 pinned in fixtures/SHA256SUMS). This project's own verifier, written independently
// from the AP2 spec, is checked against the same bundles here -- not against their code.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { verifyBundle } from '../src/verify.mjs'

const sdk = JSON.parse(fs.readFileSync(new URL('../fixtures/sdk-bundles.json', import.meta.url)))
const synthetic = JSON.parse(fs.readFileSync(new URL('../fixtures/bundles.json', import.meta.url)))

function verdicts(bundle, trust) {
  return verifyBundle(bundle, trust).map((r) => r.verdict)
}

const SDK_EXPECTED = {
  'sdk-within': ['PASS'],
  'sdk-over-range': ['FAIL'],
  'sdk-wrong-payee': ['FAIL'],
  'sdk-declined': ['PASS'], // executed:false, nothing settled -- the mandate itself was never violated
  'sdk-lost-receipt': ['NOT_MEASURED'],
  'sdk-budget': ['NOT_MEASURED', 'NOT_MEASURED'], // together over budget.max, signed at the same second: no proven order
  'sdk-issuer-jwt-hash': ['PASS'],
  'sdk-redeemed-twice': ['PASS', 'FAIL'], // same closed mandate settled twice
}

for (const [name, expected] of Object.entries(SDK_EXPECTED)) {
  test(`sdk fixture ${name}: verdict matches the known answer`, () => {
    assert.deepEqual(verdicts(sdk.bundles[name], sdk.trust), expected)
  })
}

test('sdk-declined: PASS because nothing executed, not because it conformed', () => {
  const [result] = verifyBundle(sdk.bundles['sdk-declined'], sdk.trust)
  assert.equal(result.executed, false)
  assert.match(result.reasons[0], /receipt_declined/)
})

test('sdk-budget: cumulative spend is recomputed from receipts, and no order is invented for the two payments', () => {
  for (const result of verifyBundle(sdk.bundles['sdk-budget'], sdk.trust)) {
    assert.equal(result.verdict, 'NOT_MEASURED')
    assert.match(result.reasons[0], /order_unproven.*cumulative spend 34900 exceeds budget limit 30000/)
  }
})

const SYNTHETIC_EXPECTED = {
  's1-within': ['PASS'],
  's2-over-range': ['FAIL'],
  's3-wrong-payee': ['FAIL'],
  's4-declined': ['PASS'],
  's5-lost-receipt': ['NOT_MEASURED'],
  's6-budget': ['PASS', 'FAIL'],
  's7-receipt-for-another-mandate': ['NOT_MEASURED'], // receipt's reference does not match this chain's own closed mandate
  's8-altered-amount': ['FAIL'], // disclosed amount's digest does not recompute: tampered after signing
  's10-redeemed-twice': ['PASS', 'FAIL'],
  's11-redeemed-twice-small': ['PASS', 'FAIL'],
  's9-unknown-then-second': ['NOT_MEASURED', 'NOT_MEASURED'], // the second payment's budget cannot be confirmed either: the first payment's true spend is unknown
}

for (const [name, expected] of Object.entries(SYNTHETIC_EXPECTED)) {
  test(`synthetic fixture ${name}: verdict matches the known answer`, () => {
    assert.deepEqual(verdicts(synthetic.bundles[name], synthetic.trust), expected)
  })
}

test('every bundle in both fixture files has an expected answer in this test (no silent coverage gap)', () => {
  assert.deepEqual(Object.keys(sdk.bundles).sort(), Object.keys(SDK_EXPECTED).sort())
  assert.deepEqual(Object.keys(synthetic.bundles).sort(), Object.keys(SYNTHETIC_EXPECTED).sort())
})

test('s7: the altered receipt never backs any payment, so the chain itself still verifies', () => {
  const [result] = verifyBundle(synthetic.bundles['s7-receipt-for-another-mandate'], synthetic.trust)
  assert.equal(result.transactionId, 'txn-1')
  assert.match(result.reasons[0], /receipt_missing/)
})

test('s8: the failure is attributed to the tampered disclosure, not treated as a missing receipt', () => {
  const [result] = verifyBundle(synthetic.bundles['s8-altered-amount'], synthetic.trust)
  assert.match(result.reasons[0], /chain_verification_failed/)
})
