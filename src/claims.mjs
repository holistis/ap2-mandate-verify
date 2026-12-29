// The claims this verifier knows, per place in a chain. Anything else may be a rule or a limit it would not apply,
// so it keeps the verdict away from PASS.
const TOKEN = ['delegate_payload', '_sd_alg', '_sd', 'sd_hash', 'issuer_jwt_hash', 'iss', 'sub', 'jti', 'aud', 'nonce', 'iat', 'exp', 'nbf']
export const KNOWN = {
  token: new Set(TOKEN),
  payment: new Set(['vct', 'transaction_id', 'payee', 'payment_amount', 'payment_instrument', 'pisp', 'execution_date', 'risk_data', 'iat', 'exp', 'nbf']),
  openCheckout: new Set(['vct', 'constraints', 'cnf', 'risk_data', 'iat', 'exp', 'nbf']),
  checkout: new Set(['vct', 'checkout_jwt', 'checkout_hash', 'iat', 'exp', 'nbf']),
}

export const unknownClaims = (claims, known) => Object.keys(claims ?? {}).filter((k) => !known.has(k))
