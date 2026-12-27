// Pins the agree/diverge count against AMEP's published column so a future change to this
// project's logic cannot silently drift the number quoted in README.md without this test
// catching it (see "Resultaten-poort" / "een gepubliceerd getal moet in het bewijs blijven staan").
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { joinFamily } from '../src/join.mjs'

const sdk = JSON.parse(fs.readFileSync(new URL('../fixtures/sdk-bundles.json', import.meta.url)))
const synthetic = JSON.parse(fs.readFileSync(new URL('../fixtures/bundles.json', import.meta.url)))
const amep = JSON.parse(fs.readFileSync(new URL('../fixtures/amep-verdicts.json', import.meta.url)))

const rows = [...joinFamily('sdk', sdk, amep.families.sdk), ...joinFamily('synthetic', synthetic, amep.families.synthetic)]

test('join against AMEP: 25 payment rows, 16 agree, 9 diverge, 0 unjoinable', () => {
  assert.equal(rows.length, 25)
  assert.equal(rows.filter((r) => r.agree === true).length, 16)
  assert.equal(rows.filter((r) => r.agree === false).length, 9)
  assert.equal(rows.filter((r) => r.agree === null).length, 0)
})

test('every divergence has a named cause: redeemed-twice scope, s8 vocabulary, or the unordered sdk-budget pair', () => {
  const diverging = rows.filter((r) => r.agree === false)
  for (const r of diverging) {
    const isRedeemedTwiceScope = r.bundle.includes('redeemed-twice')
    const isS8Vocabulary = r.bundle === 's8-altered-amount'
    // The pinned AMEP file predates stafordtituss/amep#272 and still orders this pair by file position.
    const isUnorderedPair = r.bundle === 'sdk-budget'
    assert.ok(isRedeemedTwiceScope || isS8Vocabulary || isUnorderedPair, `unexpected, unexplained divergence: ${r.family}/${r.bundle} payment ${r.payment}`)
  }
})
