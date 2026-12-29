// Top-level AP2 mandate-conformance verifier: given a bundle (a root open-payment-mandate chain
// plus one or more closed-payment delegation chains, and the processor receipts), decides for
// each payment whether it conformed to the mandate's own constraints -- independently, the same
// way agent-receipt-verify and sponsored-recommendation-vectors never trust a party's own claim
// about itself. See README.md, "What this does not show", for the edges of that independence.
import { KNOWN, unknownClaims } from './claims.mjs'
import { createHash } from 'node:crypto'
import { verifyChain, verifyEs256 } from './sdjwt.mjs'
import { checkPaymentConstraints } from './constraints.mjs'
import { readCheckouts } from './checkout.mjs'
import { b64urlEncode, b64urlDecodeToString } from './b64url.mjs'

function decodeReceipt(compactJwt, processorJwk) {
  const { payload } = verifyEs256(compactJwt, processorJwk)
  if (typeof payload.reference !== 'string') throw new Error('receipt missing reference')
  if (typeof payload.status !== 'string') throw new Error('receipt missing status')
  return payload
}

// AP2's own stable receipt reference: SHA-256 of the closed mandate's bare issuer JWT
// (header.payload.signature, no disclosures), ASCII bytes, base64url -- see
// MandateClient.get_closed_mandate_jwt in the AP2 SDK.
function closedMandateReference(closedMandateIssuerJwt) {
  return b64urlEncode(createHash('sha256').update(closedMandateIssuerJwt, 'ascii').digest())
}

// What a compact JWT's signature covers: header and payload, without the signature text. The same
// signature can be spelled more than one way, so identity is never taken from the whole string.
function signedPart(compactJwt) {
  return compactJwt.split('.').slice(0, 2).join('.')
}

const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0)

// The signed time inside a compact JWT whose signature has already been checked.
function signedTime(compactJwt) {
  return JSON.parse(b64urlDecodeToString(compactJwt.split('.')[1])).iat
}

// `a` came before `b` only when the signed evidence says so: no signed time puts `a` later, and at
// least one puts it strictly earlier. The closed mandate's time is signed by the agent, the
// receipt's time by the processor. When the two contradict each other, neither order is proven.
export function precedes(a, b) {
  let earlier = false
  for (const clock of ['mandateIat', 'receiptIat']) {
    if (!Number.isFinite(a[clock]) || !Number.isFinite(b[clock])) continue
    if (a[clock] > b[clock]) return false
    if (a[clock] < b[clock]) earlier = true
  }
  return earlier
}

const CLOCK_SKEW_SECONDS = 300

// What holds for the open mandate as a whole, whatever its constraints say.
// Expiry: the AP2 SDK refuses a token past its exp, with 300 seconds of skew (sdjwt/chain.py, _check_time_claims). This
// is an audit after the fact, so the clock is the signed time inside the bundle, not today.
// Disclosure: AP2 makes only the entries of an allow-list selectively disclosable, and leaving one out only narrows what
// is allowed. Anything else left out of the open mandate is a rule this verifier cannot see.
export function checkMandate({ exps, nbfs, withheld, hops, mandateIat, receiptIat }) {
  const violations = []
  const gaps = []
  if (hops > 2) gaps.push('the chain has a delegation between the open mandate and the payment, and its rules are not evaluated')
  // Only a whole entry of an allow-list may be left out. A field inside an entry, or a claim anywhere else, may not.
  if (withheld.some((p) => !/\.allowed\[\]$/.test(p))) gaps.push('part of the open mandate was not disclosed, so a rule in it may not have been evaluated')
  if ([mandateIat, receiptIat].some((t) => t !== undefined && !Number.isFinite(t))) gaps.push('a signed time is not a number')
  if (nbfs.some((n) => !Number.isFinite(n))) gaps.push('nbf is not a number')
  else if (nbfs.length) {
    if (!Number.isFinite(mandateIat)) gaps.push('no signed time says whether this payment came after the mandate started')
    else if (mandateIat + CLOCK_SKEW_SECONDS < Math.max(...nbfs)) violations.push('mandate_not_yet_valid: the closed mandate was signed before the mandate started')
    else if (Number.isFinite(receiptIat) && receiptIat + CLOCK_SKEW_SECONDS < Math.max(...nbfs)) gaps.push('the processor receipt is signed before the mandate started')
  }
  if (exps.some((e) => !Number.isFinite(e))) gaps.push('exp is not a number, so expiry could not be checked')
  else if (exps.length) {
    const limit = Math.min(...exps) + CLOCK_SKEW_SECONDS
    const times = [mandateIat, receiptIat].filter(Number.isFinite)
    if (Number.isFinite(mandateIat) && mandateIat > limit) violations.push('mandate_expired: the closed mandate was signed after the mandate expired')
    else if (times.some((t) => t > limit)) gaps.push('the processor receipt is signed after the mandate expired')
    else if (!times.length) gaps.push('no signed time says whether this payment came before the mandate expired')
  }
  return { violations, gaps }
}

const OPEN_MANDATE_CLAIMS = new Set(['vct', 'constraints', 'cnf', 'payee', 'payment_amount', 'payment_instrument', 'pisp', 'execution_date', 'risk_data', 'iat', 'exp', 'nbf'])

function judgeMandate(facts, unknown, hopPayloads, closedPayment) {
  const judged = checkMandate(facts)
  // The payment item can state its own signing time. It has to fall inside the mandate's window as well.
  if (closedPayment.iat !== undefined) {
    const own = checkMandate({ ...facts, withheld: [], mandateIat: closedPayment.iat, receiptIat: undefined })
    judged.violations.push(...own.violations.filter((x) => !judged.violations.includes(x)))
    judged.gaps.push(...own.gaps.filter((x) => !judged.gaps.includes(x)))
  }
  const extra = [...new Set([...unknownClaims(closedPayment, KNOWN.payment), ...hopPayloads.flatMap((p) => unknownClaims(p, KNOWN.token))])]
  if (extra.length) judged.gaps.push(`the signed payment carries claims this verifier does not know: ${extra.join(', ')}`)
  if (unknown.length) judged.gaps.push(`the open mandate carries claims this verifier does not know: ${unknown.join(', ')}`)
  // A claim hidden at the top of the signed token, such as an expiry, is never read from there.
  if (hopPayloads.some((p) => '_sd' in p)) judged.gaps.push('the signed token hides claims of its own, which are not evaluated')
  return judged
}

// The verdict on the payment's constraints, under what holds for the mandate as a whole.
function underMandate(judged, { violations, gaps }) {
  if (violations.length) return { verdict: 'FAIL', reasons: [...violations, ...judged.reasons] }
  if (!gaps.length) return judged
  return { verdict: judged.verdict === 'FAIL' ? 'FAIL' : 'NOT_MEASURED', reasons: [...judged.reasons, ...gaps.map((g) => `gap: ${g}`)] }
}

// What the verified checkout chains say about one payment. Only a chain whose checkout JWT hashes to the payment's
// transaction_id is that payment's checkout. Expiry and start of the checkout mandates hold for the payment as well.
function checkoutFor(checkouts, transactionId, { mandateIat, receiptIat }) {
  const found = checkouts.verified.filter((c) => c.checkoutHash === transactionId)
  const violations = new Set()
  const gaps = new Set()
  for (const { exps, nbfs, iats, hidden, unknown } of found) {
    if (unknown.length) gaps.add(`checkout: claims this verifier does not know: ${unknown.join(', ')}`)
    if ((exps.length || nbfs.length) && !iats.length) gaps.add('checkout: no signed time says when the checkout was closed')
    // At the payment's times, and at the times the checkout mandates say they were signed themselves.
    for (const signedAt of [mandateIat, ...iats]) {
      const own = signedAt === mandateIat
      const timed = checkMandate({ exps, nbfs, withheld: [], hops: 2, mandateIat: signedAt, receiptIat: own ? receiptIat : undefined })
      for (const x of timed.violations) violations.add(`checkout: ${x}`)
      for (const x of timed.gaps) gaps.add(`checkout: ${x}`)
    }
    if (hidden) gaps.add('checkout: part of the checkout mandate was not disclosed, so a rule in it may not have been evaluated')
  }
  return { openHashes: [...new Set(found.map((c) => c.openHash))], failures: checkouts.failures, violations: [...violations].sort(), gaps: [...gaps].sort() }
}

// Redemptions of one and the same closed mandate are interchangeable, so they are simply numbered.
function isBefore(a, b) {
  return a.mandateKey === b.mandateKey ? a.redemption < b.redemption : precedes(a, b)
}

// Judges one executed payment against the others under the same open mandate. Where the signed
// times leave the order open, it is evaluated twice: with only what is certainly before it, and
// with everything that may be before it. A verdict is given only when the order cannot change it.
export function judgeExecuted(payment, all) {
  const others = all.filter((o) => o !== payment && o.openKey === payment.openKey)
  const prior = (list) => ({
    priorSpendCents: list.reduce((sum, o) => sum + (o.amountCents ?? 0), 0),
    priorExecutionCount: list.filter((o) => o.executed === true).length,
  })
  const certainly = others.filter((o) => isBefore(o, payment))
  const possibly = others.filter((o) => !isBefore(payment, o))

  const { checkout } = payment
  const least = checkPaymentConstraints(payment.openMandate, payment.closedPayment, { ...prior(certainly), checkout })
  if (least.violations.length) return { verdict: 'FAIL', reasons: [...least.violations, ...least.gaps.map((g) => `gap: ${g}`)] }

  const most = checkPaymentConstraints(payment.openMandate, payment.closedPayment, {
    ...prior(possibly),
    checkout,
    budgetUncertain: possibly.some((o) => o.executed === null || o.amountCents === null || o.paidTwice) || payment.unaccounted === true,
  })
  const gaps = most.gaps.map((g) => `gap: ${g}`)
  if (most.gaps.some((g) => g.includes('cumulative spend is uncertain'))) return { verdict: 'NOT_MEASURED', reasons: gaps }
  if (most.violations.length) {
    return { verdict: 'NOT_MEASURED', reasons: [`gap: order_unproven: no signed time says which payment came first, and in the worst order: ${most.violations.join('; ')}`, ...gaps] }
  }
  // A rule that was not evaluated, could not be read or is missing is never a PASS.
  if (gaps.length) return { verdict: 'NOT_MEASURED', reasons: gaps }
  return { verdict: 'PASS', reasons: [] }
}

// One chain read on its own: what is signed, which receipt backs it, and whether it executed.
function readPayment(chainStr, trust, state) {
  const withheld = []
  const items = verifyChain(chainStr, trust.userJwk, withheld) // throws on any crypto/structural failure
  const openMandate = items[0]
  const closedPayment = items[items.length - 1]
  if (openMandate.vct !== 'mandate.payment.open.1') throw new Error(`unexpected root vct: ${openMandate.vct}`)
  if (closedPayment.vct !== 'mandate.payment.1') throw new Error(`unexpected terminal vct: ${closedPayment.vct}`)

  // Recompute the reference independently; do not trust a receipt's own claimed reference.
  const hopStrs = chainStr.split('~~')
  const closedIssuerJwt = hopStrs[hopStrs.length - 1].split('~')[0]
  const reference = closedMandateReference(closedIssuerJwt)

  const mandateKey = signedPart(closedIssuerJwt)
  const redemption = state.redemptions.get(mandateKey) || 0
  state.redemptions.set(mandateKey, redemption + 1)
  const used = state.receiptsUsed.get(reference) || 0
  state.receiptsUsed.set(reference, used + 1)
  const receipt = state.receiptsByRef.get(reference)?.[used] ?? null
  // Only "Success" and "Error" are outcomes. Anything else leaves the payment open.
  const executed = receipt?.status === 'Success' ? true : receipt?.status === 'Error' ? false : null
  const amount = closedPayment.payment_amount?.amount
  const amountIsValid = Number.isSafeInteger(amount) && amount >= 0
  const hopPayloads = hopStrs.map((h) => JSON.parse(b64urlDecodeToString(h.split('~')[0].split('.')[1])))
  const claim = (name) => [...hopPayloads, ...items].map((p) => p?.[name]).filter((v) => v !== undefined)
  const unknown = Object.keys(openMandate).filter((k) => !OPEN_MANDATE_CLAIMS.has(k))
  const mandateIat = signedTime(closedIssuerJwt)

  return {
    openMandate,
    closedPayment,
    openKey: signedPart(hopStrs[0].split('~')[0]),
    mandateKey,
    reference,
    redemption,
    receipt,
    executed,
    // null: money moved, but how much cannot be read.
    amountCents: executed ? (amountIsValid ? amount : null) : 0,
    mandateIat,
    receiptIat: receipt?.iat,
    mandate: judgeMandate({ exps: claim('exp'), nbfs: claim('nbf'), withheld, hops: items.length, mandateIat, receiptIat: receipt?.iat }, unknown, hopPayloads, closedPayment),
  }
}

// Success receipts for one mandate that no presentation accounts for: the money may have moved more than once. The same
// receipt twice, or two receipts for one payment_id, is one payment.
function successCounts(receipts) {
  const seen = new Map()
  for (const r of receipts) {
    if (r.status !== 'Success') continue
    if (!seen.has(r.reference)) seen.set(r.reference, new Set())
    seen.get(r.reference).add(typeof r.payment_id === 'string' && r.payment_id ? `id:${r.payment_id}` : `jwt:${signedPart(r.compact)}`)
  }
  return seen
}

function outcomeOf(payment, all) {
  const { receipt, executed, reference } = payment
  let judged
  if (!receipt) judged = { verdict: 'NOT_MEASURED', reasons: ['receipt_missing: no processor receipt references this closed mandate'] }
  else if (executed === null) judged = { verdict: 'NOT_MEASURED', reasons: [`receipt_status_unknown: processor reported status "${receipt.status}", neither Success nor Error`] }
  else if (!executed) judged = { verdict: 'PASS', reasons: [`receipt_declined: processor reported status "${receipt.status}", nothing executed`] }
  else if (payment.amountCents === null) judged = { verdict: 'FAIL', reasons: ['invalid_amount: payment_amount.amount is not a non-negative integer'] }
  else judged = underMandate(judgeExecuted(payment, all), payment.mandate)

  if (payment.redemption > 0) {
    judged = { verdict: 'FAIL', reasons: ['duplicate_mandate_redeemed: this exact closed mandate was already settled earlier in this bundle', ...judged.reasons] }
  }
  return { ...judged, executed, transactionId: payment.closedPayment.transaction_id ?? null, reference }
}

function chainFailed(message) {
  return { verdict: 'FAIL', executed: null, reasons: [`chain_verification_failed: ${message}`], transactionId: null, reference: null }
}

// `bundle` is `{ chains: [string, ...], receipts: [string, ...], checkouts?: [string, ...] }` as published in the AMEP/AER-1
// conformance fixtures. `trust` is `{ userJwk, processorJwk, merchantJwk? }`. Returns one result per chain, in
// the bundle's order, each `{ verdict: 'PASS'|'FAIL'|'NOT_MEASURED', executed, reasons,
// transactionId, reference }`. The order of the chains and receipts decides no verdict.
export function verifyBundle(bundle, trust) {
  const receipts = []
  for (const r of bundle.receipts || []) {
    try {
      receipts.push({ ...decodeReceipt(r, trust.processorJwk), compact: r })
    } catch {
      // An unreadable receipt is not silently dropped: it simply cannot back any payment,
      // which `receipt_missing` already reports for whichever chain needed it.
    }
  }
  // Several receipts for one mandate: a Success is never hidden behind a decline, then the
  // processor's signed time decides, never the file.
  const rank = (r) => (r.status === 'Success' ? 0 : r.status === 'Error' ? 2 : 1)
  const time = (r) => (Number.isFinite(r.iat) ? r.iat : Number.MAX_SAFE_INTEGER)
  receipts.sort((a, b) => rank(a) - rank(b) || compare(time(a), time(b)) || compare(a.compact, b.compact))
  const receiptsByRef = new Map()
  for (const r of receipts) {
    if (!receiptsByRef.has(r.reference)) receiptsByRef.set(r.reference, [])
    receiptsByRef.get(r.reference).push(r)
  }

  const state = { receiptsByRef, receiptsUsed: new Map(), redemptions: new Map() }
  const chains = bundle.chains || []
  const read = new Array(chains.length)
  // Chains are read in the order of their own text, so which of two presentations of one mandate
  // counts as the repeat never depends on where they stand in the file.
  for (const i of [...chains.keys()].sort((a, b) => compare(String(chains[a]), String(chains[b])))) {
    try {
      read[i] = readPayment(chains[i], trust, state)
    } catch (e) {
      read[i] = { failure: e.message }
    }
  }
  const payments = read.filter((p) => !p.failure)
  const checkouts = readCheckouts(bundle.checkouts, trust)
  for (const p of payments) p.checkout = checkoutFor(checkouts, p.closedPayment.transaction_id, p)
  const successes = successCounts(receipts)
  // A Success receipt that no readable chain accounts for is money that moved, under a mandate nobody can name.
  const unaccounted = [...successes].some(([reference, seen]) => seen.size > (state.receiptsUsed.get(reference) ?? 0) && !payments.some((p) => p.reference === reference))
  if (unaccounted) for (const p of payments) p.unaccounted = true
  for (const p of payments) {
    if ((successes.get(p.reference)?.size ?? 0) <= state.receiptsUsed.get(p.reference)) continue
    p.paidTwice = true
    p.mandate.gaps.push('the processor signed more Success receipts for this mandate than it was presented, so it may have been paid more than once')
  }
  return read.map((p) => {
    if (p.failure) return chainFailed(p.failure)
    try {
      return outcomeOf(p, payments)
    } catch (e) {
      return chainFailed(e.message)
    }
  })
}
