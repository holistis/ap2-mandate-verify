// Inputs built to slip a payment past the verifier. The bundles are signed here with keys of this
// test, so that amounts, times and spellings can be chosen freely.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { verifyBundle } from '../src/verify.mjs'

const keys = () => generateKeyPairSync('ec', { namedCurve: 'P-256' })
const [user, agent, processor] = [keys(), keys(), keys()]
const jwk = (k) => k.publicKey.export({ format: 'jwk' })
const trust = { userJwk: jwk(user), processorJwk: jwk(processor) }
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const hash = (s) => createHash('sha256').update(s, 'ascii').digest('base64url')
function jwt(key, header, payload) {
  const input = `${b64({ alg: 'ES256', ...header })}.${b64(payload)}`
  return `${input}.${sign('sha256', Buffer.from(input), { key: key.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`
}

// One open mandate with a budget of 300.00.
const disclosure = b64(['salt', { vct: 'mandate.payment.open.1', constraints: [{ type: 'payment.budget', currency: 'USD', max: 300 }], cnf: { jwk: jwk(agent) } }])
const root = jwt(user, { typ: 'dc+sd-jwt' }, { delegate_payload: [{ '...': hash(disclosure) }] })

let nonce = 0
function pay(amount, iat, rootJwt = root) {
  const rootToken = `${rootJwt}~${disclosure}~`
  const closed = jwt(agent, { typ: 'kb+sd-jwt' }, { iat, nonce: nonce++, sd_hash: hash(rootToken), delegate_payload: [{ vct: 'mandate.payment.1', transaction_id: `t${nonce}`, payment_amount: { amount, currency: 'USD' } }] })
  return { chain: `${rootToken}~${closed}~`, reference: hash(closed) }
}
const receipt = (payment, iat, status = 'Success') => jwt(processor, { typ: 'JWT' }, { status, iat, reference: payment.reference })
const run = (chains, receipts) => verifyBundle({ chains, receipts }, trust)
const verdicts = (chains, receipts) => run(chains, receipts).map((r) => r.verdict)

test('another spelling of the open mandate signature does not split the budget', () => {
  const a = pay(20000, 1)
  const b = pay(20000, 2, `${root}=`)
  assert.deepEqual(verdicts([a.chain, b.chain], [receipt(a, 1), receipt(b, 2)]), ['PASS', 'FAIL'])
})

test('another spelling of the closed mandate signature is still the same mandate, redeemed twice', () => {
  const a = pay(100, 1)
  const closed = a.chain.split('~~')[1].slice(0, -1)
  const respelled = { chain: `${a.chain.split('~~')[0]}~~${closed}=~`, reference: hash(`${closed}=`) }
  const results = run([a.chain, respelled.chain], [receipt(a, 1), receipt(respelled, 2)])
  assert.deepEqual(results.map((r) => r.verdict).sort(), ['FAIL', 'PASS'])
  assert.match(results.flatMap((r) => r.reasons).join(), /duplicate_mandate_redeemed/)
})

test('a decline followed by a success counts as executed, in either file order', () => {
  const a = pay(99900, 1)
  const receipts = [receipt(a, 1, 'Error'), receipt(a, 2)]
  for (const order of [receipts, [...receipts].reverse()]) {
    const [r] = run([a.chain], order)
    assert.equal(r.executed, true)
    assert.equal(r.verdict, 'FAIL')
  }
})

test('a receipt status that is neither Success nor Error leaves the payment open', () => {
  const a = pay(100, 1)
  assert.deepEqual(verdicts([a.chain], [receipt(a, 1, 'Pending')]), ['NOT_MEASURED'])
})

for (const [name, bad] of [['negative', -20000], ['text', '100'], ['missing', undefined], ['fraction', 0.5]]) {
  test(`a ${name} amount fails itself and never makes room for another payment`, () => {
    const payments = [pay(20000, 1), pay(20000, 1), pay(bad, 1)]
    const got = verdicts(payments.map((p) => p.chain), payments.map((p) => receipt(p, 1)))
    assert.equal(got[2], 'FAIL')
    assert.ok(got[0] !== 'PASS' && got[1] !== 'PASS', got.join())
  })
}

test('one mandate presented twice in two spellings: each chain keeps its verdict in either file order', () => {
  const a = pay(100, 1)
  const chains = [a.chain, `${a.chain}x`]
  const receipts = [receipt(a, 1)]
  const byChain = (order) => Object.fromEntries(run(order, receipts).map((r, i) => [order[i], `${r.verdict} ${r.executed}`]))
  assert.deepEqual(byChain([...chains].reverse()), byChain(chains))
})

test('receipt times that are not numbers cannot make the receipt order decide', () => {
  const a = pay(99900, 1)
  const [x, y, z] = [receipt(a, 5), receipt(a, 10, 'Error'), receipt(a, 'z', 'Pending')]
  const seen = new Set([[x, y, z], [x, z, y], [y, x, z], [y, z, x], [z, x, y], [z, y, x]].map((o) => JSON.stringify(run([a.chain], o))))
  assert.equal(seen.size, 1)
})

test('command line: exit code 0 only when every payment passes', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap2-'))
  const cli = fileURLToPath(new URL('../bin/verify-ap2-bundle.mjs', import.meta.url))
  const [a, b] = [pay(20000, 1), pay(20000, 1)]
  const exit = (chains, receipts) => {
    fs.writeFileSync(path.join(dir, 'b.json'), JSON.stringify({ chains, receipts }))
    fs.writeFileSync(path.join(dir, 't.json'), JSON.stringify(trust))
    return spawnSync(process.execPath, [cli, path.join(dir, 'b.json'), path.join(dir, 't.json')]).status
  }
  assert.equal(exit([a.chain], [receipt(a, 1)]), 0)
  assert.equal(exit([a.chain, b.chain], [receipt(a, 1), receipt(b, 1)]), 3) // together over budget, order unproven
  assert.equal(exit([a.chain, b.chain], [receipt(a, 1), receipt(b, 2)]), 1)
  fs.rmSync(dir, { recursive: true, force: true })
})
