// payment.reference: the payment must be for a checkout made under the open checkout mandate the user named. Every chain
// is signed with keys made by this test.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { verifyBundle } from '../src/verify.mjs'

const key = () => generateKeyPairSync('ec', { namedCurve: 'P-256' })
const [user, agent, processor, merchant, stranger] = [key(), key(), key(), key(), key()]
const jwk = (k) => k.publicKey.export({ format: 'jwk' })
const trust = { userJwk: jwk(user), processorJwk: jwk(processor), merchantJwk: jwk(merchant) }

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const hash = (s) => createHash('sha256').update(s, 'utf8').digest('base64url')
const jwt = (header, payload, k) => {
  const input = `${b64({ alg: 'ES256', ...header })}.${b64(payload)}`
  return `${input}.${sign('sha256', Buffer.from(input), { key: k.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`
}
const element = (value) => {
  const d = b64([randomBytes(16).toString('base64url'), value])
  return { disclosure: d, ref: { '...': hash(d) } }
}
const NOW = 1800000000

// An SD-JWT with one disclosed delegate_payload item, and a kb+sd-jwt hop bound to it.
function rootToken(item, signer) {
  const e = element(item)
  return `${jwt({ typ: 'example+sd-jwt' }, { delegate_payload: [e.ref], _sd_alg: 'sha-256' }, signer)}~${e.disclosure}~`
}
function hop(previous, item, signer, extra = {}) {
  const e = element(item)
  const token = jwt({ typ: 'kb+sd-jwt' }, { delegate_payload: [e.ref], sd_hash: hash(previous), _sd_alg: 'sha-256', iat: NOW, ...extra }, signer)
  return { jwt: token, chain: `${previous}~${token}~${e.disclosure}~` }
}

const openCheckout = ({ signer = user, sku = 'headphones', ...more } = {}) =>
  rootToken({ vct: 'mandate.checkout.open.1', constraints: [{ type: 'checkout.line_items', sku }], cnf: { jwk: jwk(agent) }, iat: NOW - 100, exp: NOW + 3600, ...more }, signer)
const cart = (id, signer = merchant) => jwt({ typ: 'JWT' }, { id }, signer)
const closedCheckout = (open, checkoutJwt, { signer = agent, checkoutHash = hash(checkoutJwt), vct = 'mandate.checkout.1' } = {}) =>
  hop(open, { vct, checkout_jwt: checkoutJwt, checkout_hash: checkoutHash }, signer).chain

const OPEN = openCheckout()
const OTHER = openCheckout({ sku: 'television' })
const CART = cart('cart-1')

function judge({ checkouts, reference = hash(OPEN), transactionId = hash(CART), constraint = {}, using = trust, amount = 100, payHop = {}, item = {}, mandate = {}, paidAt = NOW + 5 } = {}) {
  const root = rootToken({
    vct: 'mandate.payment.open.1',
    constraints: [{ type: 'payment.amount_range', currency: 'USD', max: 200 }, { type: 'payment.reference', conditional_transaction_id: reference, ...constraint }],
    cnf: { jwk: jwk(agent) },
    iat: NOW - 100,
    exp: NOW + 9000,
    ...mandate,
  }, user)
  const paid = hop(root, { vct: 'mandate.payment.1', transaction_id: transactionId, payment_amount: { amount, currency: 'USD' }, ...item }, agent, payHop)
  const receipt = jwt({ typ: 'JWT' }, { reference: hash(paid.jwt), status: 'Success', iat: paidAt }, processor)
  const bundle = { chains: [paid.chain], receipts: [receipt] }
  if (checkouts !== undefined) bundle.checkouts = checkouts
  return verifyBundle(bundle, using)[0]
}
const is = (expected, options, reason) => {
  const r = judge(options)
  assert.equal(r.verdict, expected, r.reasons.join(' | '))
  if (reason) assert.match(r.reasons.join(' | '), reason)
}

const GOOD = closedCheckout(OPEN, CART)

test('a payment for a checkout under the named open checkout passes', () => {
  is('PASS', { checkouts: [GOOD] })
  is('PASS', { checkouts: [GOOD], using: { userJwk: trust.userJwk, processorJwk: trust.processorJwk } })
})

test('a payment for a checkout under another open checkout fails', () => {
  is('FAIL', { checkouts: [closedCheckout(OTHER, CART)] }, /payment reference mismatch/)
  is('FAIL', { checkouts: [GOOD], reference: hash(OTHER) }, /payment reference mismatch/)
})

test('no checkout for this payment is not measured', () => {
  is('NOT_MEASURED', {}, /no verified checkout chain/)
  is('NOT_MEASURED', { checkouts: [] })
  is('NOT_MEASURED', { checkouts: 'none' })
  // The right open checkout, but another cart than the one paid: the transaction_id binding.
  is('NOT_MEASURED', { checkouts: [closedCheckout(OPEN, cart('cart-2'))] })
  // The named hash itself as transaction_id proves nothing.
  is('NOT_MEASURED', { checkouts: [GOOD], transactionId: hash(OPEN) })
})

test('a checkout chain that does not verify counts for nothing', () => {
  const bad = [
    closedCheckout(openCheckout({ signer: stranger }), CART), // open checkout not signed by the user
    closedCheckout(OPEN, CART, { signer: stranger }), // closed checkout not signed by the named agent
    closedCheckout(OPEN, CART, { checkoutHash: hash(cart('cart-2')) }), // claims a hash its JWT does not have
    closedCheckout(OPEN, CART, { vct: 'mandate.payment.1' }),
    OPEN,
    `${GOOD}anything`,
    'garbage',
    null,
  ]
  for (const c of bad) is('NOT_MEASURED', { checkouts: [c] }, /did not verify/)
  // A closed hop taken from under the named open checkout and put under another does not bind.
  const moved = `${OPEN}~${GOOD.split('~~')[1]}`
  is('PASS', { checkouts: [moved] })
  is('NOT_MEASURED', { checkouts: [`${OTHER}~${GOOD.split('~~')[1]}`] }, /sd_hash mismatch/)
  // The user signed it, but the merchant key the caller trusts did not sign the cart.
  const forged = cart('cart-1', stranger)
  is('NOT_MEASURED', { checkouts: [closedCheckout(OPEN, forged)], transactionId: hash(forged) })
})

test('the same cart under two open checkouts is ambiguous, in either order', () => {
  for (const checkouts of [[GOOD, closedCheckout(OTHER, CART)], [closedCheckout(OTHER, CART), GOOD]]) is('NOT_MEASURED', { checkouts }, /ambiguous/)
})

test('the time limits of the checkout mandate hold for the payment', () => {
  const expired = openCheckout({ exp: NOW - 1000 })
  is('FAIL', { checkouts: [closedCheckout(expired, CART)], reference: hash(expired) }, /checkout: mandate_expired/)
  const early = openCheckout({ nbf: NOW + 1000 })
  is('FAIL', { checkouts: [closedCheckout(early, CART)], reference: hash(early) }, /checkout: mandate_not_yet_valid/)
})

test('a reference that cannot be read, or an unknown field beside it, is not a PASS', () => {
  is('NOT_MEASURED', { checkouts: [GOOD], constraint: { conditional_transaction_id: 7 } }, /cannot be read/)
  is('NOT_MEASURED', { checkouts: [GOOD], constraint: { also: 1 } })
})

test('a matching checkout does not hide another violation', () => is('FAIL', { checkouts: [GOOD], amount: 201 }))

test('times and hidden claims elsewhere in the chain are not skipped', () => {
  // A checkout signed after its own open checkout expired, for a payment dated before that.
  const open = openCheckout({ exp: NOW - 1000 })
  const late = closedCheckout(open, CART)
  is('FAIL', { checkouts: [late], reference: hash(open), payHop: { iat: NOW - 2000 }, paidAt: NOW - 1999 }, /checkout: mandate_expired/)
  // Money moved before the mandate started.
  is('NOT_MEASURED', { checkouts: [GOOD], mandate: { nbf: NOW - 100 }, paidAt: NOW - 4000 }, /before the mandate started/)
  // An expiry hidden at the top of the closed hop, shown or not.
  const past = b64(['salt', 'exp', NOW - 4000])
  is('NOT_MEASURED', { checkouts: [GOOD], payHop: { _sd: [hash(past)] } }, /hides claims/)
})

const closedWith = (open, extraItem = {}, extraHop = {}) => hop(open, { vct: 'mandate.checkout.1', checkout_jwt: CART, checkout_hash: hash(CART), ...extraItem }, agent, extraHop).chain

test('a checkout with no signed time cannot show it was made before the open one expired', () => {
  const open = openCheckout({ exp: NOW - 1000 })
  is('NOT_MEASURED', { checkouts: [closedWith(open, {}, { iat: undefined })], reference: hash(open), payHop: { iat: NOW - 2000 }, paidAt: NOW - 1999 }, /when the checkout was closed/)
})

test('the closed checkout item\'s own late time counts', () => {
  const open = openCheckout({ exp: NOW + 100 })
  is('FAIL', { checkouts: [closedWith(open, { iat: NOW + 5000 })], reference: hash(open) }, /checkout: mandate_expired/)
})

test('a checkout signed after expiry fails even when the payment was on time', () => {
  const open = openCheckout({ exp: NOW + 100 })
  is('FAIL', { checkouts: [closedWith(open, {}, { iat: NOW + 5000 })], reference: hash(open) }, /checkout: mandate_expired/)
})

test('a receipt signed after the checkout expired is never a PASS', () => {
  const open = openCheckout({ exp: NOW + 100 })
  is('NOT_MEASURED', { checkouts: [closedWith(open)], reference: hash(open), paidAt: NOW + 5000 }, /checkout: the processor receipt/)
})

test('an unknown claim anywhere in the payment or checkout keeps the verdict away from PASS', () => {
  is('NOT_MEASURED', { checkouts: [GOOD], payHop: { max_total: 1 } }, /does not know: max_total/)
  const open = openCheckout({ max_total: 1 })
  is('NOT_MEASURED', { checkouts: [closedWith(open)], reference: hash(open) }, /does not know: max_total/)
  is('NOT_MEASURED', { checkouts: [closedWith(OPEN, { max_total: 1 })] }, /does not know: max_total/)
})

test('the payment item\'s own signing time falls inside the mandate window too', () => {
  is('FAIL', { item: { iat: NOW + 90000 } }, /mandate_expired/)
})
