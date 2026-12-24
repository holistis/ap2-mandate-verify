// AP2's payment_receipt.json schema (google-agentic-commerce/AP2, code/sdk/schemas/ap2) has no
// amount or currency field: status, iss, iat, reference, payment_id, psp_confirmation_id and
// network_confirmation_id, nothing else. verifyOnePayment (src/verify.mjs) takes the executed
// amount entirely from the mandate chain's own payment_amount -- the one thing a receipt could
// never contradict, because it never carries a number to contradict it with. This file proves
// that gap two ways: empirically, across every receipt this repository ships, and constructively,
// by showing a receipt that tries to disclose a different settled amount changes nothing.
//
// This is the same gap AMEP's own published LIMITS.md names under "Outside AMEP": "AP2 payment
// receipts carry no amount, so AMEP's AP2 profile takes the executed amount from the closed
// mandate, on the processor's word." Our own verifier has the identical blind spot; this is not
// a claim made about someone else's tool that we exempt our own from.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { createHash, createSign, generateKeyPairSync } from 'node:crypto'
import { verifyBundle } from '../src/verify.mjs'
import { verifyEs256 } from '../src/sdjwt.mjs'
import { b64urlEncode } from '../src/b64url.mjs'

function signEs256(payload, privateKey) {
  const header = { alg: 'ES256', typ: 'JWT' }
  const h = b64urlEncode(Buffer.from(JSON.stringify(header)))
  const p = b64urlEncode(Buffer.from(JSON.stringify(payload)))
  const signedInput = `${h}.${p}`
  const sig = createSign('sha256').update(signedInput).sign({ key: privateKey, dsaEncoding: 'ieee-p1363' })
  return `${signedInput}.${b64urlEncode(sig)}`
}

test('empirical: none of the 22 receipts this repository ships carries an amount, currency, or value field', () => {
  const files = ['bundles.json', 'sdk-bundles.json']
  let total = 0
  for (const f of files) {
    const d = JSON.parse(fs.readFileSync(new URL(`../fixtures/${f}`, import.meta.url)))
    for (const bundle of Object.values(d.bundles)) {
      for (const r of bundle.receipts || []) {
        const { payload } = verifyEs256(r, d.trust.processorJwk)
        total += 1
        const keys = Object.keys(payload)
        assert.ok(
          !keys.some((k) => /amount|currency|value/i.test(k)),
          `receipt carries an unexpected amount-like field: ${keys.join(', ')}`
        )
      }
    }
  }
  assert.ok(total >= 20, `expected at least 20 receipts across both fixture files, counted ${total}`)
})

test('constructive: a receipt that discloses a different settled amount than the mandate changes nothing', () => {
  const sdk = JSON.parse(fs.readFileSync(new URL('../fixtures/sdk-bundles.json', import.meta.url)))
  const base = sdk.bundles['sdk-within']
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = publicKey.export({ format: 'jwk' })
  const trustWithTestKey = { ...sdk.trust, processorJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } }

  // Recompute the real reference for this chain the same way verify.mjs does, so our
  // self-signed receipt binds to the actual mandate, not an arbitrary string.
  const hopStrs = base.chains[0].split('~~')
  const closedIssuerJwt = hopStrs[hopStrs.length - 1].split('~')[0]
  const reference = b64urlEncode(createHash('sha256').update(closedIssuerJwt, 'ascii').digest())

  // The mandate in sdk-within authorizes 19900 cents. Two receipts: one processor honestly
  // adds the true settled amount (matches), one adds a different one (a misrouted or partial
  // settlement, say). Both are fully valid, correctly signed, Success receipts for this exact
  // mandate reference -- the only two fields verifyOnePayment reads at all.
  const honestReceipt = signEs256(
    { status: 'Success', iss: 'test-processor', iat: 1, reference, payment_id: 'p-1', amount: 19900 },
    privateKey
  )
  const mismatchedReceipt = signEs256(
    { status: 'Success', iss: 'test-processor', iat: 1, reference, payment_id: 'p-1', amount: 50000 },
    privateKey
  )

  const honestResult = verifyBundle({ chains: [base.chains[0]], receipts: [honestReceipt] }, trustWithTestKey)
  const mismatchedResult = verifyBundle({ chains: [base.chains[0]], receipts: [mismatchedReceipt] }, trustWithTestKey)

  // Both come back PASS, identically -- a disclosed `amount` of 50000 next to a 19900 mandate
  // changes nothing, because verifyOnePayment never reads any field but `status` and
  // `reference` from the receipt. The gap is not "we didn't test for this"; it's that the
  // schema and the code both have nowhere to put the check even if we wanted to run it.
  assert.equal(honestResult[0].verdict, 'PASS')
  assert.equal(mismatchedResult[0].verdict, 'PASS')
  assert.deepEqual(honestResult, mismatchedResult)
})

// Credit: babyblueviper1 (Federico Blanco Sánchez-Llanos), AP2#424
// (https://github.com/google-agentic-commerce/AP2/issues/424#issuecomment-8037333862). He
// published a real receipt (his own format, not AP2's) that keeps a processor-asserted
// `expected_amount` apart from an independently chain-read `observed_amount`, then pointed out
// a sharper case than the two tests above: a receipt whose self-reported amount *agrees* with
// the mandate still tells you nothing, if the only check run is "does the receipt's number
// match the mandate's number." AP2 has neither field today; this demonstrates why adding just
// an amount (the fix we proposed in AP2#424) would not be enough on its own.
function receiptAgreesWithMandateOnly(receiptAmount, mandateAmount) {
  return receiptAmount === mandateAmount
}

test('constructive: a receipt amount that agrees with the mandate still cannot catch a settlement that moved something else', () => {
  const mandateAmount = 19900
  const receiptAmount = 19900 // a compromised or merely careless receipt can just copy the mandate's own number
  const chainObservedSettlement = 50000 // babyblueviper1's exhibit: the settlement's own Transfer logs, read independently of both parties

  assert.equal(
    receiptAgreesWithMandateOnly(receiptAmount, mandateAmount),
    true,
    'a naive amount-field check (receipt vs mandate only) reports agreement'
  )
  assert.notEqual(
    chainObservedSettlement,
    receiptAmount,
    'yet the independently observed settlement moved a different amount entirely'
  )
})
