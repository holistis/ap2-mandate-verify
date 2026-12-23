// Pure join logic, used by bin/join-with-amep.mjs and tested directly in test/join.test.mjs.
import { verifyBundle } from './verify.mjs'

export const OUR_TO_AMEP = { PASS: 'preserved', FAIL: 'violated', NOT_MEASURED: 'unresolved' }

export function joinFamily(familyName, fixture, amepFamily) {
  const rows = []
  for (const [bundleName, bundle] of Object.entries(fixture.bundles)) {
    const ours = verifyBundle(bundle, fixture.trust)
    const theirs = amepFamily.vectors[bundleName]
    if (!theirs) {
      rows.push({ family: familyName, bundle: bundleName, payment: null, ours: ours.map((r) => r.verdict), theirs: 'MISSING FROM amep-verdicts.json', agree: null })
      continue
    }
    ours.forEach((ourResult, i) => {
      const theirPayment = theirs.payments[i]
      const ourMapped = OUR_TO_AMEP[ourResult.verdict]
      const theirOutcome = theirPayment ? theirPayment.outcome : 'MISSING'
      rows.push({
        family: familyName,
        bundle: bundleName,
        payment: i + 1,
        transactionId: ourResult.transactionId,
        ours: ourResult.verdict,
        oursMapped: ourMapped,
        theirs: theirOutcome,
        agree: ourMapped === theirOutcome,
        ourReasons: ourResult.reasons,
      })
    })
  }
  return rows
}
