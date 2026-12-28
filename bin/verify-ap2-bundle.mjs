#!/usr/bin/env node
// Usage: node bin/verify-ap2-bundle.mjs <bundle.json> <trust.json>
// <bundle.json>: { "chains": ["<dSD-JWT chain>", ...], "receipts": ["<compact JWT>", ...], "checkouts": ["<checkout chain>", ...] }
// <trust.json>: { "userJwk": {...}, "processorJwk": {...}, "merchantJwk": {...} }   (checkouts and merchantJwk are optional)
// Exit code: 0 every payment PASS, 1 at least one FAIL, 2 wrong usage, 3 no FAIL but at least one
// NOT_MEASURED. Anything but 0 means conformance was not established.
import fs from 'node:fs'
import { verifyBundle } from '../src/verify.mjs'

const [bundlePath, trustPath] = process.argv.slice(2)
if (!bundlePath || !trustPath) {
  console.error('usage: verify-ap2-bundle.mjs <bundle.json> <trust.json>')
  process.exit(2)
}
const bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'))
const trust = JSON.parse(fs.readFileSync(trustPath, 'utf8'))

if (!Array.isArray(bundle?.chains) || !bundle.chains.length) {
  console.error('the bundle has no chains, so nothing was checked')
  process.exit(2)
}

const results = verifyBundle(bundle, trust)
let exitCode = 0
for (const [i, r] of results.entries()) {
  console.log(`payment ${i + 1} (${r.transactionId ?? 'unknown'}): ${r.verdict}${r.executed === false ? ' (not executed)' : ''}`)
  for (const reason of r.reasons) console.log(`  - ${reason}`)
  if (r.verdict === 'FAIL') exitCode = 1
  if (r.verdict === 'NOT_MEASURED' && exitCode === 0) exitCode = 3
}
process.exit(exitCode)
