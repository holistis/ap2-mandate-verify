// Independent SD-JWT (RFC 9901) and AP2 dSD-JWT delegation-chain (draft-gco-oauth-delegate-sd-jwt-00
// section 6) parser and verifier, written from the published AP2 SDK source
// (google-agentic-commerce/AP2, code/sdk/python/ap2/sdk/sdjwt, commit e1ea56d) and the SD-JWT RFC,
// not from any other verifier's code. No dependencies beyond node:crypto.
import { createPublicKey, createVerify } from 'node:crypto'
import { b64urlDecode, b64urlDecodeToString, decodeJwtSegment, hashAscii } from './b64url.mjs'

const TYP_ROOT = new Set(['example+sd-jwt', 'dc+sd-jwt', 'sd-jwt'])
const TYP_TERMINAL = new Set(['kb+sd-jwt', 'kb-sd-jwt'])
const TYP_INTERMEDIATE = new Set(['kb+sd-jwt+kb', 'kb-sd-jwt+kb'])

export function jwkToKeyObject(jwk) {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') throw new Error(`unsupported key type: ${jwk.kty}/${jwk.crv}`)
  return createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' })
}

// ES256 JWS signatures are the raw r||s concatenation (IEEE P1363), not DER.
export function verifyEs256(compactJwt, jwk) {
  const parts = compactJwt.split('.')
  if (parts.length !== 3) throw new Error('malformed compact JWT: expected 3 dot-separated parts')
  const [h, p, s] = parts
  const signedInput = `${h}.${p}`
  const signature = b64urlDecode(s)
  // RFC 7515 4.1.11: a header marked critical that the reader does not implement makes the signature invalid. None are.
  if (decodeJwtSegment(h, 'header').crit !== undefined) throw new Error('JWT header carries crit, and no critical extension is supported')
  const key = jwkToKeyObject(jwk)
  const ok = createVerify('sha256').update(signedInput).verify({ key, dsaEncoding: 'ieee-p1363' }, signature)
  if (!ok) throw new Error('ES256 signature verification failed')
  return { header: decodeJwtSegment(h, 'header'), payload: decodeJwtSegment(p, 'payload') }
}

// Parses one compact SD-JWT or KB-SD-JWT segment (header.payload.sig~disclosure~disclosure~[kbJwt]).
export function parseToken(tokenStr) {
  if (typeof tokenStr !== 'string' || !tokenStr) throw new Error('empty token')
  if (tokenStr.startsWith('~')) throw new Error('malformed SD-JWT: empty issuer JWT')
  if (!tokenStr.includes('~')) throw new Error('malformed SD-JWT: missing disclosure separator')
  const parts = tokenStr.split('~')
  const issuerJwt = parts[0]
  const disclosureParts = parts.slice(1, -1)
  if (disclosureParts.some((d) => !d)) throw new Error('malformed SD-JWT: empty disclosure segment')
  let disclosures, kbJwt
  if (tokenStr.endsWith('~')) {
    disclosures = disclosureParts
    kbJwt = null
  } else {
    disclosures = disclosureParts
    kbJwt = parts[parts.length - 1]
  }
  const [hSeg, pSeg] = issuerJwt.split('.')
  const header = decodeJwtSegment(hSeg, 'header')
  const payload = decodeJwtSegment(pSeg, 'payload')
  const sdAlg = typeof payload._sd_alg === 'string' ? payload._sd_alg : null
  const typ = typeof header.typ === 'string' ? header.typ : null
  const sdJwt = disclosures.length ? `${issuerJwt}~${disclosures.join('~')}~` : `${issuerJwt}~`
  const canonical = kbJwt ? sdJwt + kbJwt : sdJwt
  return { issuerJwt, disclosures, kbJwt, header, payload, sdAlg, typ, sdJwt, canonical }
}

function disclosureByDigest(disclosures, sdAlg, digest) {
  for (const d of disclosures) {
    if (hashAscii(d, sdAlg) === digest) return d
  }
  return null
}

// Recursively resolves both SD-JWT redaction styles against the token's own disclosure set:
//  - object-property redaction: an object carrying `_sd: [digest, ...]`, resolved from a
//    3-element disclosure `[salt, name, value]`.
//  - array-element redaction: an array entry that is exactly `{"...": digest}`, resolved from a
//    2-element disclosure `[salt, value]`.
// Resolved values are walked again, since AP2 mandates nest one redaction inside another
// (an open mandate's own constraints array redacts its allowed-payee list the same way).
// `consumed`, when passed, collects every disclosure string actually used, so a caller can tell
// a legitimately-withheld disclosure (never referenced by any digest: fine) from an orphan one
// (sent, but not referenced anywhere a digest could claim it: not fine, see `delegatePayloadItems`).
// `withheld`, when passed, collects where a digest had no disclosure: that part of the signed content was not shown.
export function resolveDisclosures(node, disclosures, sdAlg, consumed = null, withheld = null, path = '') {
  if (Array.isArray(node)) {
    const out = []
    for (const el of node) {
      if (el !== null && typeof el === 'object' && !Array.isArray(el) && Object.keys(el).length === 1 && '...' in el) {
        const raw = disclosureByDigest(disclosures, sdAlg, el['...'])
        if (raw === null) { withheld?.push(`${path}[]`); continue } // undisclosed: per RFC 9901, an array element with no matching disclosure is simply omitted
        consumed?.add(raw)
        const decoded = JSON.parse(b64urlDecodeToString(raw))
        if (!Array.isArray(decoded) || decoded.length !== 2) throw new Error('array-element disclosure must be a 2-element [salt, value] array')
        out.push(resolveDisclosures(decoded[1], disclosures, sdAlg, consumed, withheld, `${path}[]`))
      } else {
        out.push(resolveDisclosures(el, disclosures, sdAlg, consumed, withheld, `${path}[]`))
      }
    }
    return out
  }
  if (node !== null && typeof node === 'object') {
    const out = {}
    for (const [k, v] of Object.entries(node)) {
      if (k === '_sd') continue
      // Assigning __proto__ would set a prototype and hide the value from every later check; a stray ... is a digest nobody reads.
      if (k === '__proto__' || k === '...') throw new Error(`reserved claim name ${k}`)
      out[k] = resolveDisclosures(v, disclosures, sdAlg, consumed, withheld, `${path}.${k}`)
    }
    if (node._sd !== undefined && !Array.isArray(node._sd)) throw new Error('_sd must be a list of digests')
    const sdDigests = node._sd ?? []
    for (const digest of sdDigests) {
      const raw = disclosureByDigest(disclosures, sdAlg, digest)
      if (raw === null) { withheld?.push(`${path}.?`); continue } // undisclosed object property: omitted, not an error
      consumed?.add(raw)
      const decoded = JSON.parse(b64urlDecodeToString(raw))
      if (!Array.isArray(decoded) || decoded.length !== 3) throw new Error('object-property disclosure must be a 3-element [salt, name, value] array')
      // RFC 9901 forbids these names: a claim called _sd or ... would smuggle digests past the resolver.
      // A name that is not text, such as ["_sd"], would become that very key on assignment.
      if (typeof decoded[1] !== 'string') throw new Error('disclosure claim name is not a string')
      if (['_sd', '...', '__proto__'].includes(decoded[1])) throw new Error(`disclosure uses the reserved claim name ${decoded[1]}`)
      if (Object.hasOwn(out, decoded[1])) throw new Error(`disclosure overwrites the signed claim ${decoded[1]}`)
      out[decoded[1]] = resolveDisclosures(decoded[2], disclosures, sdAlg, consumed, withheld, `${path}.${decoded[1]}`)
    }
    return out
  }
  return node
}

// Resolves `payload.delegate_payload` (an array per draft-gco-oauth-delegate-sd-jwt-00 §5.1.4)
// into its disclosed item dicts. AP2's own hops always carry exactly one. Also rejects a token
// that sends a disclosure no digest in its signed payload ever referenced: a legitimately
// withheld disclosure is simply absent, so a disclosure that *is* present but unreferenced is
// either corrupted data from a mutated digest, or an attempt to smuggle something past a
// verifier that only checks what it expects to find.
export function delegatePayloadItems(token, withheld = null) {
  const consumed = new Set()
  const resolvedPayload = resolveDisclosures(token.payload, token.disclosures, token.sdAlg, consumed, withheld)
  const orphans = token.disclosures.filter((d) => !consumed.has(d))
  if (orphans.length) throw new Error(`token carries ${orphans.length} disclosure(s) not referenced by any digest in its signed payload`)
  const items = Array.isArray(resolvedPayload.delegate_payload) ? resolvedPayload.delegate_payload : []
  if (items.some((x) => x === null || typeof x !== 'object' || Array.isArray(x))) throw new Error('delegate_payload carries an item that is not an object, so it cannot be read')
  return items
}

function computeSdHash(token) {
  return hashAscii(token.sdJwt, token.sdAlg)
}
function computeIssuerJwtHash(token) {
  return hashAscii(token.issuerJwt, token.sdAlg)
}

function verifyBinding(payload, prevToken) {
  const hasSd = 'sd_hash' in payload
  const hasIss = 'issuer_jwt_hash' in payload
  if (hasSd === hasIss) throw new Error(`KB-SD-JWT payload must carry exactly one of sd_hash/issuer_jwt_hash (sd_hash=${hasSd}, issuer_jwt_hash=${hasIss})`)
  if (hasSd) {
    const expected = computeSdHash(prevToken)
    if (payload.sd_hash !== expected) throw new Error(`sd_hash mismatch: expected ${expected}, got ${payload.sd_hash}`)
  } else {
    const expected = computeIssuerJwtHash(prevToken)
    if (payload.issuer_jwt_hash !== expected) throw new Error(`issuer_jwt_hash mismatch: expected ${expected}, got ${payload.issuer_jwt_hash}`)
  }
}

function findCnfJwk(delegateItems) {
  for (const item of delegateItems) {
    if (item && typeof item === 'object' && item.cnf && typeof item.cnf === 'object' && item.cnf.jwk) return item.cnf.jwk
  }
  return null
}

// Joining two dSD-JWT segments with `~~` swallows one of the two tildes that should sit either
// side of the join (hop i's own trailing `~`, and the leading `~` that starts hop i+1): splitting
// back on `~~` loses that trailing tilde from every non-final segment. Restore it, unless the
// segment turns out to have carried zero disclosures to begin with (it already ends in a bare,
// complete 3-part JWT with nothing stripped).
function canonicalChainSegment(segment, index, total) {
  if (index === total - 1 || segment.endsWith('~')) return segment
  const lastPart = segment.split('~').at(-1)
  if (lastPart.split('.').length === 3) return segment
  return `${segment}~`
}

// Verifies a full `~~`-joined dSD-JWT chain against the given root issuer key, walking cnf.jwk
// hop to hop exactly as draft-gco-oauth-delegate-sd-jwt-00 section 6 describes, and returns the
// resolved delegate-payload item for every hop in order (root first).
export function verifyChain(chainStr, rootIssuerJwk, withheld = null) {
  const hopStrs = chainStr.split('~~')
  if (!hopStrs.length) throw new Error('empty chain')
  const hops = hopStrs.map((h, i) => parseToken(canonicalChainSegment(h, i, hopStrs.length)))
  // No hop is followed by a separate key-binding JWT here, and text that nothing verifies is not part of a valid chain.
  if (hops.some((h) => h.kbJwt)) throw new Error('chain carries text after a last tilde that nothing verifies')

  const root = hops[0]
  if (root.typ !== null && !TYP_ROOT.has(root.typ)) throw new Error(`unexpected root typ: ${root.typ}`)
  verifyEs256(root.issuerJwt, rootIssuerJwk)
  const rootItems = delegatePayloadItems(root, withheld)
  if (rootItems.length !== 1) throw new Error(`root hop: expected exactly 1 disclosed delegate_payload item, got ${rootItems.length}`)

  const resolvedItems = [rootItems[0]]
  let prevToken = root
  let prevItems = rootItems
  for (let i = 1; i < hops.length; i++) {
    const hop = hops[i]
    if (!TYP_TERMINAL.has(hop.typ) && !TYP_INTERMEDIATE.has(hop.typ)) throw new Error(`hop ${i}: unexpected typ ${hop.typ}`)
    const signingJwk = findCnfJwk(prevItems)
    if (!signingJwk) throw new Error(`hop ${i}: preceding hop carries no cnf.jwk to verify against`)
    verifyEs256(hop.issuerJwt, signingJwk)
    verifyBinding(hop.payload, prevToken)
    const items = delegatePayloadItems(hop, withheld)
    const isLast = i === hops.length - 1
    if (isLast && items.length !== 1) throw new Error(`terminal hop: expected exactly 1 disclosed delegate_payload item, got ${items.length}`)
    resolvedItems.push(items[0] ?? null)
    prevToken = hop
    prevItems = items
  }
  return resolvedItems
}
