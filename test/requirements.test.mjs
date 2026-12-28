// The mandate side under a valid signature. Every chain here is signed correctly with keys made by this test, so only
// the rules themselves differ. A rule the verifier cannot evaluate, cannot read or cannot see must never end in PASS.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { verifyBundle } from '../src/verify.mjs'

const key = () => generateKeyPairSync('ec', { namedCurve: 'P-256' })
const user = key()
const agent = key()
const processor = key()
const subAgent = key()
const trust = { userJwk: user.publicKey.export({ format: 'jwk' }), processorJwk: processor.publicKey.export({ format: 'jwk' }) }

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const hash = (s) => createHash('sha256').update(s, 'ascii').digest('base64url')
const jwt = (header, payload, privateKey) => {
  const input = `${b64({ alg: 'ES256', ...header })}.${b64(payload)}`
  return `${input}.${sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`
}
const element = (value) => {
  const d = b64([randomBytes(16).toString('base64url'), value])
  return { disclosure: d, ref: { '...': hash(d) } }
}

const SHOP = { id: 'shop', name: 'Shop', website: 'https://shop.example' }
const CARD = { id: 'card-1', type: 'card', description: 'Card 1' }
const NOW = 1800000000
const RANGE = { type: 'payment.amount_range', currency: 'USD', max: 20000 }
const PAYEES = { type: 'payment.allowed_payees', allowed: [SHOP] }
const BUDGET = { type: 'payment.budget', max: 300, currency: 'USD' }

// One payment under one open mandate, with a Success receipt. `open` and `closed` override the mandate contents;
// `withheld` are extra disclosable constraint elements the agent does not send.
// `repeat` adds a second payment a minute later and returns both verdicts. `via` puts a delegation with those
// constraints between the open mandate and the payment.
function judge({ open = {}, closed = {}, constraints = [RANGE, PAYEES, BUDGET], withheld = [], closedIat = NOW, receiptIat = NOW + 5, repeat = false, via = null, extraReceipts = [], receiptFields = {}, tail = '', root: rootClaims = {}, rootDisclosures = [] } = {}) {
  const hidden = withheld.map(element)
  const mandate = {
    vct: 'mandate.payment.open.1',
    constraints: Array.isArray(constraints) ? [...constraints, ...hidden.map((h) => h.ref)] : constraints,
    cnf: { jwk: agent.publicKey.export({ format: 'jwk' }) },
    iat: NOW - 100,
    exp: NOW + 3600,
    ...open,
  }
  for (const k of Object.keys(mandate)) if (mandate[k] === undefined) delete mandate[k]
  const openItem = element(mandate)
  const rootJwt = jwt({ typ: 'example+sd-jwt' }, { delegate_payload: [openItem.ref], _sd_alg: 'sha-256', ...rootClaims }, user.privateKey)
  const root = `${rootJwt}~${[openItem.disclosure, ...rootDisclosures].join('~')}~`
  const pay = (n, signedAt, paidAt) => {
    const payment = { vct: 'mandate.payment.1', transaction_id: `txn-${n}`, payee: SHOP, payment_amount: { amount: 10000, currency: 'USD' }, payment_instrument: CARD, ...closed }
    const item = element(payment)
    let previous = root
    let middle = ''
    if (via) {
      const passedOn = element({ vct: 'mandate.payment.open.1', constraints: via, cnf: { jwk: subAgent.publicKey.export({ format: 'jwk' }) } })
      const middleJwt = jwt({ typ: 'kb+sd-jwt+kb' }, { delegate_payload: [passedOn.ref], sd_hash: hash(root), _sd_alg: 'sha-256' }, agent.privateKey)
      previous = `${middleJwt}~${passedOn.disclosure}~`
      middle = `~${previous}`
    }
    const hop = { delegate_payload: [item.ref], aud: 'cp', nonce: 'n', sd_hash: hash(previous), _sd_alg: 'sha-256' }
    if (signedAt !== null) hop.iat = signedAt
    const hopJwt = jwt({ typ: 'kb+sd-jwt' }, hop, (via ? subAgent : agent).privateKey)
    const receipt = { reference: hash(hopJwt), status: 'Success', ...receiptFields }
    if (paidAt !== null) receipt.iat = paidAt
    const sealed = (body) => jwt({ typ: 'JWT' }, body, processor.privateKey)
    const others = (n === 0 ? extraReceipts : []).map((more) => sealed({ ...receipt, ...more }))
    return { chain: `${root}${middle}~${hopJwt}~${item.disclosure}~${tail}`, receipts: [sealed(receipt), ...others] }
  }
  const made = [pay(0, closedIat, receiptIat)]
  if (repeat) made.push(pay(1, closedIat + 60, receiptIat + 60))
  const results = verifyBundle({ chains: made.map((m) => m.chain), receipts: made.flatMap((m) => m.receipts) }, trust)
  return repeat ? results : results[0]
}

const is = (expected, options) => {
  const r = judge(options)
  assert.equal(r.verdict, expected, r.reasons.join(' | '))
}

test('the builder itself: an ordinary payment inside every rule passes', () => is('PASS', {}))
test('and one over the maximum fails', () => is('FAIL', { closed: { payment_amount: { amount: 20001, currency: 'USD' } } }))

test('a rule this verifier does not evaluate is not a PASS', () => {
  is('NOT_MEASURED', { constraints: [RANGE, BUDGET, { type: 'payment.execution_date', not_after: '2000-01-01' }], closed: { execution_date: '2030-01-01' } })
  is('NOT_MEASURED', { constraints: [RANGE, { type: 'payment.allowed_pisps', allowed: [{ legal_name: 'Other' }] }] })
  is('NOT_MEASURED', { constraints: [RANGE, { type: 'payment.reference', conditional_transaction_id: 'x' }] })
  is('NOT_MEASURED', { constraints: [RANGE, { type: 'payment.daily_limit', max: 1 }] })
  is('NOT_MEASURED', { constraints: [RANGE, null] })
})

test('the frequency of a recurring payment is not evaluated, so a repeat payment is not a PASS', () => {
  const verdicts = (frequency) => judge({ constraints: [RANGE, BUDGET, { type: 'payment.agent_recurrence', frequency, max_occurrences: 5 }], repeat: true }).map((r) => r.verdict)
  assert.deepEqual(verdicts('ON_DEMAND'), ['PASS', 'PASS'])
  assert.deepEqual(verdicts('MONTHLY'), ['PASS', 'NOT_MEASURED'])
  assert.deepEqual(verdicts(undefined), ['PASS', 'NOT_MEASURED'])
})

test('a delegation in between has rules of its own that are not evaluated, so the payment is not a PASS', () => {
  is('NOT_MEASURED', { via: [{ type: 'payment.amount_range', currency: 'USD', max: 1 }] })
  is('FAIL', { via: [], closed: { payment_amount: { amount: 20001, currency: 'USD' } } })
})

test('a second Success receipt for another payment is money that may have moved twice', () => {
  is('NOT_MEASURED', { extraReceipts: [{ payment_id: 'second' }] })
  is('NOT_MEASURED', { extraReceipts: [{ iat: NOW + 9 }] })
  is('PASS', { extraReceipts: [{ status: 'Error' }] })
  is('PASS', { extraReceipts: [{}] })
  is('PASS', { receiptFields: { payment_id: 'one' }, extraReceipts: [{ iat: NOW + 9 }] })
  // And then what the next payment has left of the budget is not known either.
  const both = judge({ constraints: [RANGE, { ...BUDGET, max: 250 }], repeat: true, extraReceipts: [{ payment_id: 'second' }] })
  assert.deepEqual(both.map((r) => r.verdict), ['NOT_MEASURED', 'NOT_MEASURED'])
})

test('text after the last tilde is not verified by anything, so the chain does not pass', () => {
  is('FAIL', { tail: 'anything' })
  is('FAIL', { tail: 'a.b.c' })
})

test('claims that are hidden, unknown or unreadable are not a PASS', () => {
  const past = b64(['salt', 'exp', NOW - 9000])
  is('NOT_MEASURED', { root: { _sd: [hash(past)] } })
  is('NOT_MEASURED', { root: { _sd: [hash(past)] }, rootDisclosures: [past] })
  is('FAIL', { root: { exp: NOW - 9000 } })
  const hiddenId = b64(['salt', 'id', 'another-shop'])
  is('NOT_MEASURED', { constraints: [{ type: 'payment.allowed_payees', allowed: [{ name: SHOP.name, website: SHOP.website, _sd: [hash(hiddenId)] }] }] })
  is('NOT_MEASURED', { open: { max_total: 1 } })
  is('NOT_MEASURED', { constraints: [{ ...RANGE, max_per_day: 1 }] })
  is('FAIL', { open: { nbf: NOW + 4000 } })
  is('PASS', { open: { nbf: NOW + 200 } })
  is('NOT_MEASURED', { open: { nbf: 'later' } })
  is('NOT_MEASURED', { open: { exp: null } })
  is('NOT_MEASURED', { closedIat: String(NOW + 9000) })
  is('NOT_MEASURED', { receiptIat: String(NOW + 9000) })
  is('FAIL', { open: { max: 1, _sd: 'x' } })
})

test('a field withheld from the payment itself could be anything, so it is not a PASS', () => {
  is('NOT_MEASURED', { closed: { _sd: [hash(b64(['salt', 'exp', NOW - 9000]))] } })
})

test('a Success receipt no readable chain accounts for leaves the budget unknown', () => {
  is('NOT_MEASURED', { extraReceipts: [{ reference: 'some-other-mandate' }] })
  is('PASS', { extraReceipts: [{ reference: 'some-other-mandate', status: 'Error' }] })
})

test('a violation stays a FAIL next to a rule that cannot be evaluated', () => {
  is('FAIL', { constraints: [RANGE, { type: 'payment.daily_limit' }], closed: { payment_amount: { amount: 99999, currency: 'USD' } } })
})

test('a limit that cannot be read is not a limit that was met', () => {
  const huge = { amount: 100000000, currency: 'USD' }
  for (const budget of [{ type: 'payment.budget', currency: 'USD' }, { ...BUDGET, max: 'abc' }, { ...BUDGET, max: '300' }, { ...BUDGET, max: -1 }]) {
    is('NOT_MEASURED', { constraints: [budget], closed: { payment_amount: huge } })
  }
  for (const range of [{ type: 'payment.amount_range', currency: 'USD' }, { ...RANGE, max: 'abc' }, { ...RANGE, max: {} }, { ...RANGE, min: 'abc' }]) {
    is('NOT_MEASURED', { constraints: [range], closed: { payment_amount: huge } })
  }
  is('NOT_MEASURED', { constraints: [{ type: 'payment.amount_range', max: 20000 }], closed: { payment_amount: { amount: 100, currency: 'JPY' } } })
  is('NOT_MEASURED', { constraints: [RANGE, BUDGET, { type: 'payment.agent_recurrence', frequency: 'DAILY', max_occurrences: 'abc' }] })
  is('NOT_MEASURED', { constraints: [{ type: 'payment.allowed_payment_instruments', allowed: [{ type: 'card' }] }], closed: { payment_instrument: { type: 'card' } } })
  is('NOT_MEASURED', { constraints: [{ type: 'payment.allowed_payees' }] })
})

test('an instrument without an id is not on a list of ids', () => {
  is('FAIL', { constraints: [{ type: 'payment.allowed_payment_instruments', allowed: [CARD] }], closed: { payment_instrument: { type: 'card' } } })
  is('PASS', { constraints: [{ type: 'payment.allowed_payment_instruments', allowed: [CARD] }] })
})

test('a mandate without a readable list of constraints is not a mandate without limits', () => {
  is('NOT_MEASURED', { constraints: { type: 'payment.budget', max: 1, currency: 'USD' } })
  is('NOT_MEASURED', { constraints: 'none' })
  is('NOT_MEASURED', { open: { constraints: undefined } })
  is('PASS', { constraints: [] })
})

test('a constraint the agent did not disclose is a rule the verifier cannot see', () => {
  is('NOT_MEASURED', { constraints: [RANGE, PAYEES], withheld: [BUDGET] })
  // Withholding entries of an allow-list only narrows what is allowed, so that stays as it was.
  const other = element({ id: 'other', name: 'Other', website: 'https://other.example' })
  is('PASS', { constraints: [RANGE, { type: 'payment.allowed_payees', allowed: [SHOP, other.ref] }] })
})

test('values the open mandate presets must be the values paid', () => {
  is('PASS', { open: { payee: SHOP, payment_amount: { currency: 'USD', amount: 10000 }, payment_instrument: CARD, execution_date: '2027-01-01' }, closed: { execution_date: '2027-01-01' } })
  is('FAIL', { open: { payment_amount: { amount: 19900, currency: 'USD' } } })
  is('FAIL', { open: { payment_instrument: { ...CARD, id: 'card-2' } } })
  is('FAIL', { open: { execution_date: '2027-01-01' } })
  is('FAIL', { open: { payee: { id: 'other', name: 'Other' } } })
})

test('an expired mandate authorizes nothing', () => {
  is('FAIL', { closedIat: NOW + 4000, receiptIat: NOW + 4001 })
  is('PASS', { closedIat: NOW + 3700, receiptIat: NOW + 3700 }) // inside the 300 seconds of clock skew the AP2 SDK allows
  // The agent says before, the processor says after: the processor executed it late, or one clock is wrong.
  is('NOT_MEASURED', { closedIat: NOW, receiptIat: NOW + 4000 })
  is('NOT_MEASURED', { closedIat: null, receiptIat: null })
  is('NOT_MEASURED', { open: { exp: 'tomorrow' } })
  is('PASS', { open: { exp: undefined } })
})

test('a pre-set payment service that differs is not a PASS', () => {
  is('NOT_MEASURED', { open: { pisp: { legal_name: 'A' } }, closed: { pisp: { legal_name: 'B' } } })
  is('PASS', { open: { pisp: { legal_name: 'A', brand_name: 'a' } }, closed: { pisp: { brand_name: 'a', legal_name: 'A' } } })
})

test('a violation stays a FAIL when something about the mandate itself cannot be checked', () => {
  is('FAIL', { closed: { payment_amount: { amount: 20001, currency: 'USD' } }, receiptIat: NOW + 4000 })
})
