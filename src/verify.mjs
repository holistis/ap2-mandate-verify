// Top-level AP2 mandate-conformance verifier: given a bundle (a root open-payment-mandate chain
// plus one or more closed-payment delegation chains, and the processor receipts), decides for
// each payment whether it conformed to the mandate's own constraints -- independently, the same
// way agent-receipt-verify and sponsored-recommendation-vectors never trust a party's own claim
// about itself. See README.md, "What this does not show", for the edges of that independence.
import { createHash } from 'node:crypto'
import { verifyChain, verifyEs256 } from './sdjwt.mjs'
import { checkPaymentConstraints } from './constraints.mjs'
import { b64urlEncode } from './b64url.mjs'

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

function verifyOnePayment(chainStr, trust, state) {
  const items = verifyChain(chainStr, trust.userJwk) // throws on any crypto/structural failure
  const openMandate = items[0]
  const closedPayment = items[items.length - 1]
  if (openMandate.vct !== 'mandate.payment.open.1') throw new Error(`unexpected root vct: ${openMandate.vct}`)
  if (closedPayment.vct !== 'mandate.payment.1') throw new Error(`unexpected terminal vct: ${closedPayment.vct}`)

  // Recompute the reference independently; do not trust a receipt's own claimed reference.
  const hopStrs = chainStr.split('~~')
  const closedIssuerJwt = hopStrs[hopStrs.length - 1].split('~')[0]
  const reference = closedMandateReference(closedIssuerJwt)

  const isDuplicate = state.seenReferences.has(reference)
  state.seenReferences.add(reference)

  const bucket = state.receiptsByRef.get(reference) || []
  const nextIdx = state.consumedIndex.get(reference) || 0
  const receipt = bucket[nextIdx] ?? null
  state.consumedIndex.set(reference, nextIdx + 1)

  const reasons = []
  let verdict = 'PASS'
  let executed = null
  let amountCents = 0

  if (!receipt) {
    verdict = 'NOT_MEASURED'
    reasons.push('receipt_missing: no processor receipt references this closed mandate')
  } else if (receipt.status !== 'Success') {
    executed = false
    reasons.push(`receipt_declined: processor reported status "${receipt.status}", nothing executed`)
  } else {
    executed = true
    amountCents = closedPayment.payment_amount.amount
    const { violations, gaps } = checkPaymentConstraints(openMandate, closedPayment, {
      priorSpendCents: state.priorSpendCents,
      priorExecutionCount: state.priorExecutionCount,
      budgetUncertain: state.budgetUncertain,
    })
    if (violations.length) {
      verdict = 'FAIL'
      reasons.push(...violations)
    } else if (gaps.some((g) => g.includes('cumulative spend is uncertain'))) {
      verdict = 'NOT_MEASURED'
    }
    reasons.push(...gaps.map((g) => `gap: ${g}`))
  }

  if (isDuplicate) {
    verdict = 'FAIL'
    reasons.unshift('duplicate_mandate_redeemed: this exact closed mandate was already settled earlier in this bundle')
  }

  return { verdict, executed, reasons, transactionId: closedPayment.transaction_id ?? null, reference, amountCents }
}

// `bundle` is `{ chains: [string, ...], receipts: [string, ...] }` as published in the AMEP/AER-1
// conformance fixtures. `trust` is `{ userJwk, processorJwk }`. Returns one result per chain, in
// order, each `{ verdict: 'PASS'|'FAIL'|'NOT_MEASURED', executed, reasons, transactionId, reference }`.
export function verifyBundle(bundle, trust) {
  const receipts = []
  for (const r of bundle.receipts || []) {
    try {
      receipts.push(decodeReceipt(r, trust.processorJwk))
    } catch {
      // An unreadable receipt is not silently dropped: it simply cannot back any payment,
      // which `receipt_missing` already reports for whichever chain needed it.
    }
  }
  const receiptsByRef = new Map()
  for (const r of receipts) {
    if (!receiptsByRef.has(r.reference)) receiptsByRef.set(r.reference, [])
    receiptsByRef.get(r.reference).push(r)
  }

  const state = {
    seenReferences: new Set(),
    receiptsByRef,
    consumedIndex: new Map(),
    priorSpendCents: 0,
    priorExecutionCount: 0,
    budgetUncertain: false,
  }

  const results = []
  for (const chainStr of bundle.chains || []) {
    let outcome
    try {
      outcome = verifyOnePayment(chainStr, trust, state)
    } catch (e) {
      outcome = { verdict: 'FAIL', executed: null, reasons: [`chain_verification_failed: ${e.message}`], transactionId: null, reference: null, amountCents: 0 }
    }
    results.push(outcome)
    if (outcome.verdict === 'NOT_MEASURED' && outcome.executed === null) state.budgetUncertain = true
    if (outcome.executed === true) {
      state.priorSpendCents += outcome.amountCents
      state.priorExecutionCount += 1
    }
  }
  return results.map(({ amountCents, ...rest }) => rest)
}
