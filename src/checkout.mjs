// The checkout behind a payment, for AP2's `payment.reference` constraint. That constraint names, as
// `conditional_transaction_id`, the sd-hash of the user's open checkout mandate (the SDK's compute_sd_hash). A payment's
// `transaction_id` is the hash of the merchant's checkout JWT. The two are joined by a checkout chain: the open checkout
// mandate signed by the user, then the closed one signed by the agent it names, carrying that JWT and its hash.
import { createHash } from 'node:crypto'
import { parseToken, delegatePayloadItems, verifyChain, verifyEs256 } from './sdjwt.mjs'
import { b64urlEncode, hashAscii } from './b64url.mjs'
import { KNOWN, unknownClaims } from './claims.mjs'

// One `<open checkout>~~<closed checkout>~` chain. Throws unless every part of the link is verified. The merchant's
// signature is checked only when the caller trusts a merchant key.
export function readCheckout(chainStr, trust) {
  const hopStrs = chainStr.split('~~')
  if (hopStrs.length !== 2) throw new Error(`a checkout chain has 2 hops, got ${hopStrs.length}`)
  const items = verifyChain(chainStr, trust.userJwk)
  const [open, closed] = items
  if (open?.vct !== 'mandate.checkout.open.1') throw new Error(`unexpected open checkout vct: ${open?.vct}`)
  if (closed?.vct !== 'mandate.checkout.1') throw new Error(`unexpected closed checkout vct: ${closed?.vct}`)
  const jwt = closed.checkout_jwt
  if (typeof jwt !== 'string' || !jwt) throw new Error('the closed checkout discloses no checkout_jwt')
  const checkoutHash = b64urlEncode(createHash('sha256').update(jwt, 'utf8').digest())
  if (closed.checkout_hash !== checkoutHash) throw new Error('checkout_hash is not the hash of checkout_jwt')
  if (trust.merchantJwk) verifyEs256(jwt, trust.merchantJwk)

  // The same bytes the closed hop is bound to: the open SD-JWT with its disclosures and its trailing tilde.
  const tokens = [parseToken(hopStrs[0].endsWith('~') ? hopStrs[0] : `${hopStrs[0]}~`), parseToken(hopStrs[1])]
  const withheld = []
  for (const t of tokens) delegatePayloadItems(t, withheld)
  const claim = (name) => [...tokens.map((t) => t.payload), ...items].map((p) => p?.[name]).filter((v) => v !== undefined)
  return {
    openHash: hashAscii(tokens[0].sdJwt, tokens[0].sdAlg),
    checkoutHash,
    exps: claim('exp'),
    nbfs: claim('nbf'),
    // The open mandate's iat says when it was made; the closed one must fall inside the open one's window.
    iats: [tokens[1].payload.iat, closed.iat].filter((v) => v !== undefined),
    unknown: [...unknownClaims(open, KNOWN.openCheckout), ...unknownClaims(closed, KNOWN.checkout), ...tokens.flatMap((t) => unknownClaims(t.payload, KNOWN.token))],
    // A hidden property could be an expiry. Hidden list entries are not looked at: checkout constraints are not evaluated at all.
    hidden: withheld.some((p) => p.endsWith('.?') || p === '.delegate_payload[]') || tokens.some((t) => '_sd' in t.payload),
  }
}

// Every presented checkout chain, verified or not. The order of the list decides nothing.
export function readCheckouts(chains, trust) {
  const verified = []
  const failures = []
  for (const c of Array.isArray(chains) ? chains : []) {
    try {
      verified.push(readCheckout(c, trust))
    } catch (e) {
      failures.push(e.message)
    }
  }
  return { verified, failures: failures.sort() }
}
