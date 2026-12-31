// The claims this verifier knows, per place in a chain. Anything else may be a rule or a limit it would not apply,
// so it keeps the verdict away from PASS.
const TOKEN = ['delegate_payload', '_sd_alg', '_sd', 'sd_hash', 'issuer_jwt_hash', 'iss', 'sub', 'jti', 'aud', 'nonce', 'iat', 'exp', 'nbf']
export const KNOWN = {
  token: new Set(TOKEN),
  payment: new Set(['vct', 'transaction_id', 'payee', 'payment_amount', 'payment_instrument', 'pisp', 'execution_date', 'risk_data', 'iat', 'exp', 'nbf']),
  openCheckout: new Set(['vct', 'constraints', 'cnf', 'risk_data', 'iat', 'exp', 'nbf']),
  checkout: new Set(['vct', 'checkout_jwt', 'checkout_hash', 'iat', 'exp', 'nbf']),
}

// The same one level down, for the objects AP2 defines. pisp and risk_data are free-form and are not looked into.
const PAYEE = ['id', 'name', 'website']
const INSTRUMENT = ['id', 'type', 'description']
const INSIDE = { payee: PAYEE, payment_instrument: INSTRUMENT, payment_amount: ['amount', 'currency'], cnf: ['jwk', 'kid'] }
const JWK = ['kty', 'crv', 'x', 'y', 'kid', 'alg', 'use', 'key_ops', 'x5u', 'x5c', 'x5t', 'x5t#S256']
const ALLOWED = { 'payment.allowed_payees': PAYEE, 'payment.allowed_payment_instruments': INSTRUMENT }

// A known name does not make its value readable: an object where text belongs can carry a rule of its own.
const OBJECTS = new Set([...Object.keys(INSIDE), 'constraints', 'pisp', 'risk_data', 'delegate_payload', '_sd', 'jwk'])
const isPlain = (v) => v === null || typeof v !== 'object' || (Array.isArray(v) && v.every((e) => e === null || typeof e !== 'object'))
const notPlain = (object, path) =>
  Object.entries(object ?? {}).filter(([k, v]) => !OBJECTS.has(k) && !isPlain(v)).map(([k]) => `${path}${k} (not a plain value)`)

const extra = (value, fields, path) => {
  if (value === undefined || value === null) return []
  if (typeof value !== 'object' || Array.isArray(value)) return [`${path} (not an object)`]
  return [...Object.keys(value).filter((k) => !fields.includes(k)).map((k) => `${path}.${k}`), ...notPlain(value, `${path}.`)]
}

export function unknownClaims(claims, known) {
  const found = [...Object.keys(claims ?? {}).filter((k) => !known.has(k)), ...notPlain(claims, '')]
  for (const [name, fields] of Object.entries(INSIDE)) found.push(...extra(claims?.[name], fields, name))
  found.push(...extra(claims?.cnf?.jwk, JWK, 'cnf.jwk'))
  for (const c of Array.isArray(claims?.constraints) ? claims.constraints : []) {
    if (!Object.hasOwn(ALLOWED, c?.type) || !Array.isArray(c.allowed)) continue
    for (const a of c.allowed) found.push(...extra(a, ALLOWED[c.type], `${c.type}.allowed`))
  }
  return [...new Set(found)]
}
