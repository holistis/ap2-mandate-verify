// Checks the bounds logic against brute force: list every order the signed times allow, and see
// whether the order can change a payment's verdict. No signatures involved, only the judging step.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { judgeExecuted, precedes } from '../src/verify.mjs'

const at = (mandateIat, receiptIat) => ({ mandateIat, receiptIat })

test('precedes: a signed time must say earlier, and no signed time may say later', () => {
  assert.equal(precedes(at(1, 5), at(2, 6)), true)
  assert.equal(precedes(at(1, 5), at(1, 6)), true) // the processor's time breaks a tie
  assert.equal(precedes(at(1, 5), at(1, 5)), false)
  assert.equal(precedes(at(1, 6), at(2, 5)), false) // contradiction: neither way round
  assert.equal(precedes(at(2, 5), at(1, 6)), false)
  assert.equal(precedes(at(1, undefined), at(2, 6)), true)
  assert.equal(precedes(at(undefined, undefined), at(2, 6)), false)
})

const orders = (a) => (a.length < 2 ? [a] : a.flatMap((x, i) => orders([...a.slice(0, i), ...a.slice(i + 1)]).map((p) => [x, ...p])))

function seeded(seed) {
  return (n) => {
    seed = (seed * 48271) % 2147483647
    return seed % n
  }
}

test('2000 random bundles: the verdict equals what all allowed orders agree on', () => {
  const pick = seeded(20261227)
  const seen = { PASS: 0, FAIL: 0, NOT_MEASURED: 0 }
  for (let run = 0; run < 2000; run++) {
    const max = 1 + pick(6) // budget in major units
    const occurrences = 1 + pick(3)
    const openMandate = { constraints: [
      { type: 'payment.amount_range', currency: 'USD', max: 100000 },
      { type: 'payment.budget', currency: 'USD', max },
      { type: 'payment.agent_recurrence', frequency: 'ON_DEMAND', max_occurrences: occurrences },
    ] }
    const payments = Array.from({ length: 2 + pick(3) }, (_, i) => {
      const amount = 50 + pick(300)
      return {
        openMandate, openKey: 'one', reference: `r${i}`, mandateKey: `m${i}`, redemption: 0, executed: true, amountCents: amount,
        closedPayment: { payment_amount: { amount, currency: 'USD' } },
        mandateIat: pick(3), receiptIat: pick(3),
      }
    })
    const allowed = orders(payments).filter((o) => o.every((p, i) => o.slice(i + 1).every((later) => !precedes(later, p))))
    for (const p of payments) {
      const broken = allowed.map((o) => {
        const upTo = o.slice(0, o.indexOf(p) + 1)
        return upTo.reduce((s, q) => s + q.amountCents, 0) > max * 100 || upTo.length > occurrences
      })
      const truth = broken.every(Boolean) ? 'FAIL' : broken.some(Boolean) ? 'NOT_MEASURED' : 'PASS'
      assert.equal(judgeExecuted(p, payments).verdict, truth, `run ${run}: ${JSON.stringify(payments)}`)
      seen[truth]++
    }
  }
  // the generator must actually reach all three outcomes, or this test proves less than it says
  assert.ok(seen.PASS > 100 && seen.FAIL > 100 && seen.NOT_MEASURED > 100, JSON.stringify(seen))
})
