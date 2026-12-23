// Base64url helpers, no padding, per RFC 4648 §5 as used throughout JOSE/SD-JWT.
import { createHash } from 'node:crypto'

export function b64urlDecode(s) {
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4))
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64')
}

export function b64urlDecodeToString(s) {
  return b64urlDecode(s).toString('utf8')
}

export function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function decodeJwtSegment(segment, name) {
  let decoded
  try {
    decoded = JSON.parse(b64urlDecodeToString(segment))
  } catch (e) {
    throw new Error(`cannot parse JWT ${name}: ${e.message}`)
  }
  if (decoded === null || typeof decoded !== 'object' || Array.isArray(decoded)) {
    throw new Error(`JWT ${name} must decode to a JSON object`)
  }
  return decoded
}

// SD-JWT RFC 9901 digest: base64url(SHA-256(ASCII(value))), value is the raw on-wire string, never its decoded form.
export function hashAscii(value, sdAlg) {
  if (sdAlg !== undefined && sdAlg !== null && sdAlg !== 'sha-256') {
    throw new Error(`unsupported _sd_alg: ${JSON.stringify(sdAlg)}`)
  }
  return b64urlEncode(createHash('sha256').update(Buffer.from(value, 'ascii')).digest())
}
