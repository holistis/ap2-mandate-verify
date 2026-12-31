import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { verifyChain } from '../src/sdjwt.mjs'

const sdk = JSON.parse(fs.readFileSync(new URL('../fixtures/sdk-bundles.json', import.meta.url)))

test('verifyChain: resolves the open mandate and the closed payment from a real two-hop chain', () => {
  const items = verifyChain(sdk.bundles['sdk-within'].chains[0], sdk.trust.userJwk)
  assert.equal(items.length, 2)
  assert.equal(items[0].vct, 'mandate.payment.open.1')
  assert.equal(items[1].vct, 'mandate.payment.1')
  assert.equal(items[1].payment_amount.amount, 19900)
})

test('verifyChain: the issuer_jwt_hash binding mode verifies just as the sd_hash mode does', () => {
  const items = verifyChain(sdk.bundles['sdk-issuer-jwt-hash'].chains[0], sdk.trust.userJwk)
  assert.equal(items[1].vct, 'mandate.payment.1')
})

test('verifyChain: a wrong root key is rejected', () => {
  const wrongKey = { ...sdk.trust.userJwk, x: sdk.trust.processorJwk.x, y: sdk.trust.processorJwk.y }
  assert.throws(() => verifyChain(sdk.bundles['sdk-within'].chains[0], wrongKey), /signature verification failed/)
})

test('verifyChain: an empty chain string is refused, not silently accepted', () => {
  assert.throws(() => verifyChain('', sdk.trust.userJwk))
})

test('a disclosure may not use the reserved claim names', async () => {
  const { resolveDisclosures } = await import('../src/sdjwt.mjs')
  const { createHash } = await import('node:crypto')
  for (const name of ['_sd', '...']) {
    const d = Buffer.from(JSON.stringify(['s', name, []])).toString('base64url')
    const digest = createHash('sha256').update(d, 'ascii').digest('base64url')
    assert.throws(() => resolveDisclosures({ _sd: [digest] }, [d], null), /reserved claim name/)
  }
})
