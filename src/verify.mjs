// Top-level AP2 mandate-conformance verifier: given a bundle (a root open-payment-mandate chain
// plus one or more closed-payment delegation chains, and the processor receipts), decides for
// each payment whether it conformed to the mandate's own constraints -- independently, the same
// way agent-receipt-verify and sponsored-recommendation-vectors never trust a party's own claim
// about itself. See README.md, "What this does not show", for the edges of that independence.
import { createHash } from 'node:crypto'
import { verifyChain, verifyEs256 } from './sdjwt.mjs'
import { checkPaymentConstraints } from './constraints.mjs'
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

  const least = checkPaymentConstraints(payment.openMandate, payment.closedPayment, prior(certainly))
  if (least.violations.length) return { verdict: 'FAIL', reasons: [...least.violations, ...least.gaps.map((g) => `gap: ${g}`)] }

  const most = checkPaymentConstraints(payment.openMandate, payment.closedPayment, {
    ...prior(possibly),
    budgetUncertain: possibly.some((o) => o.executed === null || o.amountCents === null),
  })
  const gaps = most.gaps.map((g) => `gap: ${g}`)
  if (most.gaps.some((g) => g.includes('cumulative spend is uncertain'))) return { verdict: 'NOT_MEASURED', reasons: gaps }
  if (most.violations.length) {
    return { verdict: 'NOT_MEASURED', reasons: [`gap: order_unproven: no signed time says which payment came first, and in the worst order: ${most.violations.join('; ')}`, ...gaps] }
  }
  return { verdict: 'PASS', reasons: gaps }
}

// One chain read on its own: what is signed, which receipt backs it, and whether it executed.
function readPayment(chainStr, trust, state) {
  const items = verifyChain(chainStr, trust.userJwk) // throws on any crypto/structural failure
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
    mandateIat: signedTime(closedIssuerJwt),
    receiptIat: receipt?.iat,
  }
}

function outcomeOf(payment, all) {
  const { receipt, executed, reference } = payment
  let judged
  if (!receipt) judged = { verdict: 'NOT_MEASURED', reasons: ['receipt_missing: no processor receipt references this closed mandate'] }
  else if (executed === null) judged = { verdict: 'NOT_MEASURED', reasons: [`receipt_status_unknown: processor reported status "${receipt.status}", neither Success nor Error`] }
  else if (!executed) judged = { verdict: 'PASS', reasons: [`receipt_declined: processor reported status "${receipt.status}", nothing executed`] }
  else if (payment.amountCents === null) judged = { verdict: 'FAIL', reasons: ['invalid_amount: payment_amount.amount is not a non-negative integer'] }
  else judged = judgeExecuted(payment, all)

  if (payment.redemption > 0) {
    judged = { verdict: 'FAIL', reasons: ['duplicate_mandate_redeemed: this exact closed mandate was already settled earlier in this bundle', ...judged.reasons] }
  }
  return { ...judged, executed, transactionId: payment.closedPayment.transaction_id ?? null, reference }
}

function chainFailed(message) {
  return { verdict: 'FAIL', executed: null, reasons: [`chain_verification_failed: ${message}`], transactionId: null, reference: null }
}

// `bundle` is `{ chains: [string, ...], receipts: [string, ...] }` as published in the AMEP/AER-1
// conformance fixtures. `trust` is `{ userJwk, processorJwk }`. Returns one result per chain, in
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
  return read.map((p) => {
    if (p.failure) return chainFailed(p.failure)
    try {
      return outcomeOf(p, payments)
    } catch (e) {
      return chainFailed(e.message)
    }
  })
}
