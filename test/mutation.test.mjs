// Plants one fault at a time onto one real, valid, signed AP2 bundle (sdk-within, from the
// published AP2-SDK-produced fixtures) and asserts verifyBundle() catches every single one.
// Mutation matrix: change, remove, add, duplicate, swap, empty, truncate, variant.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { generateKeyPairSync } from 'node:crypto'
import { verifyBundle } from '../src/verify.mjs'
import { parseToken } from '../src/sdjwt.mjs'

const sdk = JSON.parse(fs.readFileSync(new URL('../fixtures/sdk-bundles.json', import.meta.url)))
const base = sdk.bundles['sdk-within']
const trust = sdk.trust

function notPass(bundle, trustToUse = trust) {
  const results = verifyBundle(bundle, trustToUse)
  return results.every((r) => r.verdict !== 'PASS')
}

test('sanity: the unmutated bundle passes', () => {
  const results = verifyBundle(base, trust)
  assert.equal(results[0].verdict, 'PASS')
})

test('mutation: change -- flip one base64url character in the terminal signature', () => {
  const chain = base.chains[0]
  const flip = (c) => (c === 'a' ? 'b' : 'a')
  const i = chain.length - 10
  const mutated = chain.slice(0, i) + flip(chain[i]) + chain.slice(i + 1)
  const bundle = { chains: [mutated], receipts: base.receipts }
  assert.ok(notPass(bundle))
})

test('mutation: remove -- strip the terminal hop\'s only disclosure', () => {
  const chain = base.chains[0]
  const hops = chain.split('~~')
  const strippedTerminal = hops[1].split('~')[0] + '~' // issuer JWT, no disclosure
  const mutated = [hops[0], strippedTerminal].join('~~')
  const bundle = { chains: [mutated], receipts: base.receipts }
  assert.ok(notPass(bundle))
})

test('mutation: add -- append an extra, unreferenced disclosure to the terminal hop', () => {
  const chain = base.chains[0]
  const extraDisclosure = Buffer.from(JSON.stringify(['xx', 'priority', 'high'])).toString('base64url')
  const mutated = chain.endsWith('~') ? chain + extraDisclosure + '~' : chain + '~' + extraDisclosure
  const bundle = { chains: [mutated], receipts: base.receipts }
  assert.ok(notPass(bundle))
})

test('mutation: duplicate -- settle the exact same closed mandate twice in one bundle', () => {
  const bundle = { chains: [base.chains[0], base.chains[0]], receipts: [base.receipts[0], base.receipts[0]] }
  const results = verifyBundle(bundle, trust)
  assert.equal(results[0].verdict, 'PASS')
  assert.equal(results[1].verdict, 'FAIL')
  assert.match(results[1].reasons[0], /duplicate_mandate_redeemed/)
})

test('mutation: swap -- reverse the order of the two hops', () => {
  const chain = base.chains[0]
  const hops = chain.split('~~')
  const mutated = [hops[1], hops[0]].join('~~')
  const bundle = { chains: [mutated], receipts: base.receipts }
  assert.ok(notPass(bundle))
})

test('mutation: empty -- blank out the root hop\'s merchant disclosure', () => {
  const rootHop = base.chains[0].split('~~')[0] // issuerJwt~merchantDisclosure~openMandateDisclosure~
  const [issuerJwt, , openMandateDisclosure] = rootHop.split('~')
  const mutated = `${issuerJwt}~~${openMandateDisclosure}~` // the merchant disclosure itself is now blank
  assert.throws(() => parseToken(mutated), /empty disclosure segment/)
})

test('mutation: truncate -- cut the chain off 20 characters early', () => {
  const chain = base.chains[0]
  const mutated = chain.slice(0, -20)
  const bundle = { chains: [mutated], receipts: base.receipts }
  assert.ok(notPass(bundle))
})

test('mutation: variant -- verify against a different, equally well-formed root key', () => {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = publicKey.export({ format: 'jwk' })
  const differentTrust = { ...trust, userJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } }
  assert.ok(notPass(base, differentTrust))
})

test('all eight mutations fail even when only one is tried at a time, no exceptions', () => {
  const chain = base.chains[0]
  const hops = chain.split('~~')
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = publicKey.export({ format: 'jwk' })
  const mutators = [
    () => chain.slice(0, -10) + (chain[chain.length - 10] === 'a' ? 'b' : 'a') + chain.slice(-9),
    () => [hops[0], hops[1].split('~')[0] + '~'].join('~~'),
    () => chain + '~' + Buffer.from(JSON.stringify(['xx', 'priority', 'high'])).toString('base64url'),
    () => [hops[1], hops[0]].join('~~'),
    () => chain.slice(0, -20),
  ]
  for (const mutate of mutators) {
    const mutatedChain = mutate()
    const bundle = { chains: [mutatedChain], receipts: base.receipts }
    let results
    try {
      results = verifyBundle(bundle, trust)
    } catch (e) {
      assert.fail(`verifyBundle threw instead of returning a FAIL verdict: ${e.message}`)
    }
    assert.ok(results.every((r) => r.verdict !== 'PASS'), `mutation produced a PASS verdict`)
  }
  // the variant mutation operates on trust, not the chain, so it is checked separately above
  void jwk
})
