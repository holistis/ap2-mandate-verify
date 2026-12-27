// The order of the chains and receipts in a bundle is signed by nobody, so it must decide nothing.
// The gap on sdk-budget was found by lifst-coder (ap2-evidence, stafordtituss/amep#255).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { verifyBundle } from '../src/verify.mjs'

const load = (f) => JSON.parse(fs.readFileSync(new URL(`../fixtures/${f}`, import.meta.url)))
const sdk = load('sdk-bundles.json')
const synthetic = load('bundles.json')

const orders = (a) => (a.length < 2 ? [a] : a.flatMap((x, i) => orders([...a.slice(0, i), ...a.slice(i + 1)]).map((p) => [x, ...p])))
const short = (s) => createHash('sha256').update(s).digest('hex').slice(0, 8)

// What each chain got, independent of where it stood in the file.
function perChain(chains, receipts, trust) {
  return verifyBundle({ chains, receipts }, trust)
    .map((r, i) => `${short(chains[i])} ${r.verdict} executed=${r.executed}`)
    .sort()
}

function assertSameInEveryOrder(chains, receipts, trust) {
  const asGiven = perChain(chains, receipts, trust)
  for (const c of orders(chains)) for (const r of orders(receipts)) assert.deepEqual(perChain(c, r, trust), asGiven)
}

let multiPaymentBundles = 0
for (const [family, fixture] of [['sdk', sdk], ['synthetic', synthetic]]) {
  for (const [name, b] of Object.entries(fixture.bundles)) {
    if (b.chains.length < 2) continue
    multiPaymentBundles++
    test(`${family} ${name}: the same verdicts in every order of chains and receipts`, () => {
      assertSameInEveryOrder(b.chains, b.receipts, fixture.trust)
    })
  }
}

test('the order check actually has bundles to check', () => assert.equal(multiPaymentBundles, 6))

test('spend under one open mandate never counts against another one in the same bundle', () => {
  const a = synthetic.bundles['s1-within']
  const b = synthetic.bundles['s6-budget']
  const apart = [...verifyBundle(a, synthetic.trust), ...verifyBundle(b, synthetic.trust)]
  const together = verifyBundle({ chains: [...a.chains, ...b.chains], receipts: [...a.receipts, ...b.receipts] }, synthetic.trust)
  assert.deepEqual(together.map((r) => r.verdict), apart.map((r) => r.verdict))
})

// Receipts signed with a processor key of this test, so the processor's times and statuses can be
// chosen. The mandate chains stay the published ones, still verified against the published user key.
const processor = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
function signReceipt(reference, status, iat) {
  const input = `${b64({ alg: 'ES256', typ: 'JWT' })}.${b64({ reference, status, iat })}`
  return `${input}.${sign('sha256', Buffer.from(input), { key: processor.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`
}
function withOwnProcessor(fixture, name) {
  const bundle = fixture.bundles[name]
  return {
    chains: bundle.chains,
    references: verifyBundle(bundle, fixture.trust).map((r) => r.reference),
    trust: { ...fixture.trust, processorJwk: processor.publicKey.export({ format: 'jwk' }) },
  }
}

test('same mandate second, different processor seconds: the later receipt is the one over budget', () => {
  const { chains, references, trust } = withOwnProcessor(sdk, 'sdk-budget')
  // Times inside the published mandate's validity (closed mandates signed at 1795467227, exp 1795470827).
  const receipts = [signReceipt(references[0], 'Success', 1795467400), signReceipt(references[1], 'Success', 1795467300)]
  assert.deepEqual(verifyBundle({ chains, receipts }, trust).map((r) => r.verdict), ['FAIL', 'PASS'])
  assertSameInEveryOrder(chains, receipts, trust)
})

test('the mandate times and the receipt times contradict each other: neither payment gets the blame', () => {
  const { chains, references, trust } = withOwnProcessor(synthetic, 's6-budget') // mandate times: first chain is earlier
  const receipts = [signReceipt(references[0], 'Success', 1795400300), signReceipt(references[1], 'Success', 1795400200)]
  assert.deepEqual(verifyBundle({ chains, receipts }, trust).map((r) => r.verdict), ['NOT_MEASURED', 'NOT_MEASURED'])
  assertSameInEveryOrder(chains, receipts, trust)
})

test('one mandate redeemed twice with different receipt outcomes: still independent of file order', () => {
  const { chains, references, trust } = withOwnProcessor(sdk, 'sdk-redeemed-twice')
  const receipts = [signReceipt(references[0], 'Error', 1795467300), signReceipt(references[0], 'Success', 1795467400)]
  assertSameInEveryOrder(chains, receipts, trust)
})
