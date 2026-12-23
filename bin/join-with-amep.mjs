#!/usr/bin/env node
// Joins this project's own verdicts against AMEP's published column (stafordtituss/amep,
// interop/ap2/verdicts.json), on bundle name, the same way AER-1 and AMEP joined their two
// columns on the AP2 SDK fixtures. This is a check performed AFTER our own verdicts are
// computed from the AP2 spec; it is not where our verification logic comes from.
import fs from 'node:fs'
import { joinFamily } from '../src/join.mjs'

const sdk = JSON.parse(fs.readFileSync(new URL('../fixtures/sdk-bundles.json', import.meta.url)))
const synthetic = JSON.parse(fs.readFileSync(new URL('../fixtures/bundles.json', import.meta.url)))
const amep = JSON.parse(fs.readFileSync(new URL('../fixtures/amep-verdicts.json', import.meta.url)))

const rows = [...joinFamily('sdk', sdk, amep.families.sdk), ...joinFamily('synthetic', synthetic, amep.families.synthetic)]

const agreeCount = rows.filter((r) => r.agree === true).length
const disagreeCount = rows.filter((r) => r.agree === false).length
const missingCount = rows.filter((r) => r.agree === null).length

console.log(`${rows.length} payment rows joined on bundle name + payment index.`)
console.log(`${agreeCount} agree, ${disagreeCount} diverge, ${missingCount} could not be joined (missing on one side).\n`)

for (const r of rows) {
  if (r.agree === false) {
    console.log(`DIVERGE  ${r.family}/${r.bundle} payment ${r.payment} (${r.transactionId}): ours=${r.ours}(${r.oursMapped})  amep=${r.theirs}`)
    console.log(`         our reasons: ${JSON.stringify(r.ourReasons)}`)
  } else if (r.agree === null) {
    console.log(`MISSING  ${r.family}/${r.bundle}: ${r.theirs}`)
  }
}

if (process.argv.includes('--json')) {
  console.log('\n' + JSON.stringify(rows, null, 1))
}
