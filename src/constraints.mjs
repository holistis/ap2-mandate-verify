// Payment-constraint evaluators for AP2 open payment mandates, written from the published
// AP2 SDK source (google-agentic-commerce/AP2, code/sdk/python/ap2/sdk/constraints.py,
// commit e1ea56d). Independent reimplementation: same rules, this project's own code.

const isObject = (x) => x !== null && typeof x === 'object' && !Array.isArray(x)
const isText = (x) => typeof x === 'string' && x.length > 0
const isCount = (x) => Number.isSafeInteger(x) && x >= 0

// Whether a constraint this verifier evaluates can be read, with the field types of the AP2 SDK's generated models. A
// limit that cannot be read is never a limit that was met: `amount > "abc"` and `amount > undefined` are both false.
const READABLE = {
  'payment.amount_range': (c) => isText(c.currency) && isCount(c.max) && (c.min == null || isCount(c.min)),
  'payment.allowed_payees': (c) => Array.isArray(c.allowed) && c.allowed.every(isObject),
  'payment.allowed_payment_instruments': (c) => Array.isArray(c.allowed) && c.allowed.every((a) => isObject(a) && isText(a.id)),
  'payment.budget': (c) => isText(c.currency) && Number.isFinite(c.max) && c.max >= 0,
  'payment.agent_recurrence': (c) => (c.max_occurrences == null || isCount(c.max_occurrences)) && (c.frequency == null || isText(c.frequency)),
  'payment.reference': (c) => isText(c.conditional_transaction_id),
}

// The fields each evaluated type has. Any other field is a rule nobody applies.
const FIELDS = {
  'payment.amount_range': ['currency', 'max', 'min'],
  'payment.allowed_payees': ['allowed'],
  'payment.allowed_payment_instruments': ['allowed'],
  'payment.budget': ['currency', 'max'],
  'payment.agent_recurrence': ['frequency', 'max_occurrences'],
  'payment.reference': ['conditional_transaction_id'],
}

// Key order is not a difference, everything else is.
const canonical = (v) => JSON.stringify(v, (_, x) => (isObject(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x))
const same = (a, b) => canonical(a) === canonical(b)

export function merchantMatches(candidate, target) {
  if (!candidate || !target) return false
  if (candidate.id && target.id) return candidate.id === target.id
  return Boolean(candidate.name) && candidate.name === target.name && Boolean(candidate.website) && candidate.website === target.website
}

// Returns a list of violation strings, [] if the constraint is satisfied. One function per
// constraint `type`, mirroring the SDK's per-type evaluator classes.
export function evaluateAmountRange(constraint, payment) {
  const violations = []
  const amount = payment.payment_amount
  if (constraint.currency && amount.currency !== constraint.currency) violations.push(`currency mismatch: expected ${constraint.currency}, got ${amount.currency}`)
  if (constraint.min != null && amount.amount < constraint.min) violations.push(`amount ${amount.amount} below minimum ${constraint.min}`)
  if (constraint.max != null && amount.amount > constraint.max) violations.push(`amount ${amount.amount} exceeds maximum ${constraint.max}`)
  return violations
}

export function evaluateAllowedPayees(constraint, payment) {
  const payee = payment.payee
  if ((constraint.allowed || []).some((allowed) => merchantMatches(allowed, payee))) return []
  return [`payee ${payee?.name} not in allowed list`]
}

export function evaluateAllowedPaymentInstruments(constraint, payment) {
  const instrument = payment.payment_instrument
  if (!instrument) return ['missing payment instrument']
  if ((constraint.allowed || []).some((a) => a.id === instrument.id)) return []
  return [`payment instrument ${instrument.id} not in allowed list`]
}

// The payment must be for a checkout made under the open checkout mandate the user named (PaymentReferenceEvaluator in the
// SDK). `checkout` holds what the verified checkout chains for this payment's transaction_id say (see verify.mjs). Without
// one there is nothing to compare, which is a gap and never a PASS.
export function evaluatePaymentReference(constraint, checkout) {
  const hashes = checkout?.openHashes ?? []
  if (!hashes.length) {
    const failed = checkout?.failures?.length ? ` (did not verify: ${checkout.failures.join('; ')})` : ''
    return { violations: [], gaps: [`payment.reference cannot be checked: no verified checkout chain was presented for this transaction_id${failed}`] }
  }
  const matching = hashes.filter((h) => h === constraint.conditional_transaction_id).length
  if (!matching) return { violations: [`payment reference mismatch: the checkout for this payment was made under open checkout ${[...hashes].sort().join(', ')}, not ${constraint.conditional_transaction_id}`], gaps: [] }
  if (matching < hashes.length) return { violations: [], gaps: ['payment.reference is ambiguous: this checkout is also presented under another open checkout mandate'] }
  return { violations: checkout.violations, gaps: checkout.gaps }
}

// Budget is cumulative. `priorSpendCents` must come from this verifier's own recount of earlier
// SUCCESSFUL receipts under the same open mandate (which payments count as earlier is decided in
// verify.mjs from the signed times, never from the order of the file), never from a caller-supplied
// running total ("the ledger decides, never the record" -- the same principle this project's
// sibling projects use, applied here to the agent's own claimed spend history).
export function evaluateBudget(constraint, payment, priorSpendCents) {
  if (payment.payment_amount.currency !== constraint.currency) return [`budget currency mismatch: expected ${constraint.currency}, got ${payment.payment_amount.currency}`]
  const totalSpend = priorSpendCents + payment.payment_amount.amount
  const budgetMaxCents = Math.floor(constraint.max * 100 + 1e-7) // never above what the mandate says
  if (totalSpend > budgetMaxCents) return [`cumulative spend ${totalSpend} exceeds budget limit ${budgetMaxCents} (prior spend: ${priorSpendCents})`]
  return []
}

// AgentRecurrence needs a usage count the mandate itself does not carry. We only have it when
// this verifier has already counted prior executions of the same open mandate in this bundle;
// report a gap rather than silently passing when that count is not available.
export function evaluateAgentRecurrence(constraint, priorExecutionCount) {
  if (constraint.max_occurrences == null) return { violations: [], gap: null }
  if (priorExecutionCount == null) return { violations: [], gap: 'agent_recurrence present but no prior-execution count available' }
  if (priorExecutionCount >= constraint.max_occurrences) return { violations: [`maximum occurrences exceeded: ${priorExecutionCount} >= ${constraint.max_occurrences}`], gap: null }
  return { violations: [], gap: null }
}

// A value the open mandate presets must be the value paid (check_preset_payment_claims in the SDK).
export function checkPresetPaymentClaims(openPayload, closedPayment) {
  const violations = []
  if (openPayload.payee != null && !merchantMatches(openPayload.payee, closedPayment.payee)) violations.push('pre-set payee mismatch')
  for (const claim of ['payment_amount', 'payment_instrument', 'execution_date']) {
    if (openPayload[claim] != null && !same(openPayload[claim], closedPayment[claim])) violations.push(`pre-set ${claim} mismatch`)
  }
  return violations
}

// Evaluates every constraint in the open mandate against one closed payment. `priorSpendCents`
// and `priorExecutionCount` are this bundle's own recount up to (not including) this payment.
// `budgetUncertain`: an earlier payment under this same mandate has no confirmed receipt, so the
// true cumulative spend cannot be known (it might have executed for an amount we never saw). A
// budget constraint is then reported as a gap, never silently evaluated against a possibly-wrong
// assumed-zero prior spend -- the same reasoning AMEP's "held_outcome" gap applies to this case.
export function checkPaymentConstraints(openMandate, closedPayment, { priorSpendCents, priorExecutionCount, budgetUncertain = false, checkout = null }) {
  const violations = [...checkPresetPaymentClaims(openMandate, closedPayment)]
  const gaps = []
  if (openMandate.pisp != null && !same(openMandate.pisp, closedPayment.pisp)) gaps.push('the pre-set pisp differs from the payment; the AP2 SDK does not compare this field')
  if (!Array.isArray(openMandate.constraints)) gaps.push('constraints is missing or not a list, so no limit could be evaluated')
  const constraints = Array.isArray(openMandate.constraints) ? openMandate.constraints : []
  const hasRecurrence = constraints.some((c) => c?.type === 'payment.agent_recurrence')
  if (hasRecurrence) {
    if (!constraints.some((c) => c?.type === 'payment.amount_range')) violations.push('payment.agent_recurrence requires payment.amount_range')
    if (!constraints.some((c) => c?.type === 'payment.budget')) violations.push('payment.agent_recurrence requires payment.budget')
  }
  for (const c of constraints) {
    const type = typeof c?.type === 'string' ? c.type : 'a constraint without a type'
    if (Object.hasOwn(READABLE, type) && !READABLE[type](c)) {
      gaps.push(`${type} cannot be read, so it was not evaluated`)
      continue
    }
    if (Object.hasOwn(FIELDS, type)) {
      const unknown = Object.keys(c).filter((k) => k !== 'type' && !FIELDS[type].includes(k))
      if (unknown.length) gaps.push(`${type} carries fields that are not evaluated: ${unknown.join(', ')}`)
    }
    switch (type) {
      case 'payment.amount_range':
        violations.push(...evaluateAmountRange(c, closedPayment))
        break
      case 'payment.allowed_payees':
        violations.push(...evaluateAllowedPayees(c, closedPayment))
        break
      case 'payment.allowed_payment_instruments':
        violations.push(...evaluateAllowedPaymentInstruments(c, closedPayment))
        break
      case 'payment.reference': {
        const r = evaluatePaymentReference(c, checkout)
        violations.push(...r.violations)
        gaps.push(...r.gaps)
        break
      }
      case 'payment.budget':
        if (budgetUncertain) {
          gaps.push('payment.budget cannot be confirmed: an earlier payment under this mandate has no confirmed receipt, so cumulative spend is uncertain')
        } else {
          violations.push(...evaluateBudget(c, closedPayment, priorSpendCents))
        }
        break
      case 'payment.agent_recurrence': {
        const r = evaluateAgentRecurrence(c, priorExecutionCount)
        violations.push(...r.violations)
        if (r.gap) gaps.push(r.gap)
        // The frequency says how often the agent may pay again. The AP2 SDK does not enforce it either and does not say
        // how many payments one period holds, so a repeat payment is reported, not judged.
        if (priorExecutionCount > 0 && c.frequency !== 'ON_DEMAND') gaps.push(`the recurrence frequency (${isText(c.frequency) ? c.frequency : 'not given'}) is not evaluated for this repeat payment`)
        break
      }
      default:
        gaps.push(`unrecognized constraint type, not evaluated: ${type}`)
    }
  }
  return { violations, gaps }
}
