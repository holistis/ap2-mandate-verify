// Payment-constraint evaluators for AP2 open payment mandates, written from the published
// AP2 SDK source (google-agentic-commerce/AP2, code/sdk/python/ap2/sdk/constraints.py,
// commit e1ea56d). Independent reimplementation: same rules, this project's own code.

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

// Budget is cumulative. `priorSpendCents` must come from this verifier's own recount of earlier
// SUCCESSFUL receipts under the same open mandate (which payments count as earlier is decided in
// verify.mjs from the signed times, never from the order of the file), never from a caller-supplied
// running total ("the ledger decides, never the record" -- the same principle this project's
// sibling projects use, applied here to the agent's own claimed spend history).
export function evaluateBudget(constraint, payment, priorSpendCents) {
  if (payment.payment_amount.currency !== constraint.currency) return [`budget currency mismatch: expected ${constraint.currency}, got ${payment.payment_amount.currency}`]
  const totalSpend = priorSpendCents + payment.payment_amount.amount
  const budgetMaxCents = Math.round(constraint.max * 100)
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

export function checkPresetPaymentClaims(openPayload, closedPayment) {
  const violations = []
  if (openPayload.payee != null && !merchantMatches(openPayload.payee, closedPayment.payee)) violations.push('pre-set payee mismatch')
  return violations
}

// Evaluates every constraint in the open mandate against one closed payment. `priorSpendCents`
// and `priorExecutionCount` are this bundle's own recount up to (not including) this payment.
// `budgetUncertain`: an earlier payment under this same mandate has no confirmed receipt, so the
// true cumulative spend cannot be known (it might have executed for an amount we never saw). A
// budget constraint is then reported as a gap, never silently evaluated against a possibly-wrong
// assumed-zero prior spend -- the same reasoning AMEP's "held_outcome" gap applies to this case.
export function checkPaymentConstraints(openMandate, closedPayment, { priorSpendCents, priorExecutionCount, budgetUncertain = false }) {
  const violations = [...checkPresetPaymentClaims(openMandate, closedPayment)]
  const gaps = []
  const constraints = Array.isArray(openMandate.constraints) ? openMandate.constraints : []
  const hasRecurrence = constraints.some((c) => c.type === 'payment.agent_recurrence')
  if (hasRecurrence) {
    if (!constraints.some((c) => c.type === 'payment.amount_range')) violations.push('payment.agent_recurrence requires payment.amount_range')
    if (!constraints.some((c) => c.type === 'payment.budget')) violations.push('payment.agent_recurrence requires payment.budget')
  }
  for (const c of constraints) {
    switch (c.type) {
      case 'payment.amount_range':
        violations.push(...evaluateAmountRange(c, closedPayment))
        break
      case 'payment.allowed_payees':
        violations.push(...evaluateAllowedPayees(c, closedPayment))
        break
      case 'payment.allowed_payment_instruments':
        violations.push(...evaluateAllowedPaymentInstruments(c, closedPayment))
        break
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
        break
      }
      default:
        gaps.push(`unrecognized constraint type, not evaluated: ${c.type}`)
    }
  }
  return { violations, gaps }
}
