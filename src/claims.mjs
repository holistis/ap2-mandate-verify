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
const INSIDE = { payee: PAYEE, payment_instrument: INSTRUMENT, payment_amount: ['amount', 'currency'], cnf: ['jwk'] }
const JWK = ['kty', 'crv', 'x', 'y', 'kid', 'alg', 'use', 'key_ops']
const ALLOWED = { 'payment.allowed_payees': PAYEE, 'payment.allowed_payment_instruments': INSTRUMENT }

const extra = (value, fields, path) =>
  value !== null && typeof value === 'object' ? Object.keys(value).filter((k) => !fields.includes(k)).map((k) => `${path}.${k}`) : []

export function unknownClaims(claims, known) {
  const found = Object.keys(claims ?? {}).filter((k) => !known.has(k))
  for (const [name, fields] of Object.entries(INSIDE)) found.push(...extra(claims?.[name], fields, name))
  found.push(...extra(claims?.cnf?.jwk, JWK, 'cnf.jwk'))
  for (const c of Array.isArray(claims?.constraints) ? claims.constraints : []) {
    if (!Object.hasOwn(ALLOWED, c?.type) || !Array.isArray(c.allowed)) continue
    for (const a of c.allowed) found.push(...extra(a, ALLOWED[c.type], `${c.type}.allowed`))
  }
  return [...new Set(found)]
}
