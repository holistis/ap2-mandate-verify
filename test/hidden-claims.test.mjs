// Ways a rule was once hidden from the verifier and still ended in PASS. Every chain is signed with keys made by this test.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { verifyBundle } from '../src/verify.mjs'

const key = () => generateKeyPairSync('ec', { namedCurve: 'P-256' })
const [user, agent, processor, merchant, stranger] = [key(), key(), key(), key(), key()]
const jwk = (k) => k.publicKey.export({ format: 'jwk' })
const trust = { userJwk: jwk(user), processorJwk: jwk(processor), merchantJwk: jwk(merchant) }

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const hash = (s) => createHash('sha256').update(s, 'utf8').digest('base64url')
const jwt = (header, payload, k) => {
  const input = `${b64({ alg: 'ES256', ...header })}.${b64(payload)}`
  return `${input}.${sign('sha256', Buffer.from(input), { key: k.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`
}
const element = (value) => {
  const d = b64([randomBytes(16).toString('base64url'), value])
  return { disclosure: d, ref: { '...': hash(d) } }
}
const NOW = 1800000000

// An SD-JWT with one disclosed delegate_payload item, and a kb+sd-jwt hop bound to it.
function rootToken(item, signer) {
  const e = element(item)
  return `${jwt({ typ: 'example+sd-jwt' }, { delegate_payload: [e.ref], _sd_alg: 'sha-256' }, signer)}~${e.disclosure}~`
}
function hop(previous, item, signer, extra = {}) {
  const e = element(item)
  const token = jwt({ typ: 'kb+sd-jwt' }, { delegate_payload: [e.ref], sd_hash: hash(previous), _sd_alg: 'sha-256', iat: NOW, ...extra }, signer)
  return { jwt: token, chain: `${previous}~${token}~${e.disclosure}~` }
}

const openCheckout = ({ signer = user, sku = 'headphones', ...more } = {}) =>
  rootToken({ vct: 'mandate.checkout.open.1', constraints: [{ type: 'checkout.line_items', sku }], cnf: { jwk: jwk(agent) }, iat: NOW - 100, exp: NOW + 3600, ...more }, signer)
const cart = (id, signer = merchant) => jwt({ typ: 'JWT' }, { id }, signer)
const closedCheckout = (open, checkoutJwt, { signer = agent, checkoutHash = hash(checkoutJwt), vct = 'mandate.checkout.1' } = {}) =>
  hop(open, { vct, checkout_jwt: checkoutJwt, checkout_hash: checkoutHash }, signer).chain

const OPEN = openCheckout()
const OTHER = openCheckout({ sku: 'television' })
const CART = cart('cart-1')

function judge({ checkouts, reference = hash(OPEN), transactionId = hash(CART), constraint = {}, using = trust, amount = 100, payHop = {}, item = {}, mandate = {}, paidAt = NOW + 5 } = {}) {
  const root = rootToken({
    vct: 'mandate.payment.open.1',
    constraints: [{ type: 'payment.amount_range', currency: 'USD', max: 200 }, { type: 'payment.reference', conditional_transaction_id: reference, ...constraint }],
    cnf: { jwk: jwk(agent) },
    iat: NOW - 100,
    exp: NOW + 9000,
    ...mandate,
  }, user)
  const paid = hop(root, { vct: 'mandate.payment.1', transaction_id: transactionId, payment_amount: { amount, currency: 'USD' }, ...item }, agent, payHop)
  const receipt = jwt({ typ: 'JWT' }, { reference: hash(paid.jwt), status: 'Success', iat: paidAt }, processor)
  const bundle = { chains: [paid.chain], receipts: [receipt] }
  if (checkouts !== undefined) bundle.checkouts = checkouts
  return verifyBundle(bundle, using)[0]
}

const GOOD = closedCheckout(OPEN, CART)
const P=(o)=>JSON.parse(o)
// algemene bouwer: ruwe delegate_payload + losse disclosures
const raw=(typ,dp,discs,signer,extra={},hdr={})=>`${jwt({typ,...hdr},{delegate_payload:dp,_sd_alg:'sha-256',...extra},signer)}~${discs.map(d=>d+'~').join('')}`
const closeRaw=(open,item,extra={})=>hop(open,item,agent,extra).chain
const full=({rootItem={},rootExtra={},rootHdr={},rootDp=[],payItem={},payHdr={},payDp=[],payExtra={},discs=[],rootDiscs=[],receipt={},cons=[],checkouts}={})=>{
  const ri=element({vct:'mandate.payment.open.1',constraints:[{type:'payment.amount_range',currency:'USD',max:200},...cons],cnf:{jwk:jwk(agent)},iat:NOW-100,exp:NOW+9000,...rootItem})
  const root=raw('example+sd-jwt',[ri.ref,...rootDp],[ri.disclosure,...rootDiscs],user,rootExtra,rootHdr)
  const pi=element({vct:'mandate.payment.1',transaction_id:hash(CART),payment_amount:{amount:100,currency:'USD'},payee:{id:'m1'},payment_instrument:{id:'i1'},...payItem})
  const tok=raw('kb+sd-jwt',[pi.ref,...payDp],[pi.disclosure,...discs],agent,{sd_hash:hash(root),iat:NOW,...payExtra},payHdr)
  const r=jwt({typ:'JWT'},{reference:hash(tok.split('~')[0]),status:'Success',iat:NOW+5,...receipt},processor)
  return verifyBundle({chains:[`${root}~${tok}`],receipts:[r],checkouts},trust)[0]
}
const withProto=(base,v)=>{const o={...base};Object.defineProperty(o,'__proto__',{value:v,enumerable:true});return o}
// __proto__: item zelf bouwen
function fullRaw(ro,po,rd=[],pd=[]){const e=element(ro);const root=raw('example+sd-jwt',[e.ref],[e.disclosure,...rd],user);const q=element(po);const tok=raw('kb+sd-jwt',[q.ref],[q.disclosure,...pd],agent,{sd_hash:hash(root),iat:NOW});return verifyBundle({chains:[`${root}~${tok}`],receipts:[jwt({typ:'JWT'},{reference:hash(tok.split('~')[0]),status:'Success',iat:NOW+5},processor)]},trust)[0]}
const RO={vct:'mandate.payment.open.1',constraints:[{type:'payment.amount_range',currency:'USD',max:200}],cnf:{jwk:jwk(agent)},iat:NOW-100,exp:NOW+9000}
const PO={vct:'mandate.payment.1',transaction_id:'t',payment_amount:{amount:100,currency:'USD'},payee:{id:'m1'}}
show('__proto__ in open mandaat',()=>fullRaw(withProto(RO,{max_total:1}),PO))
show('__proto__ in betaling',()=>fullRaw(RO,withProto(PO,{max_total:1})))
show('__proto__ in constraint',()=>fullRaw({...RO,constraints:[withProto(RO.constraints[0],{max_total:1})]},PO))
{const d=b64(['s','__proto__',{max_total:1}]);show('__proto__ via disclosure, open',()=>fullRaw({...RO,_sd:[hash(d)]},PO,[d]))}
show('open checkout __proto__',()=>{const o=rootToken(withProto({vct:'mandate.checkout.open.1',constraints:[],cnf:{jwk:jwk(agent)},iat:NOW-100,exp:NOW+3600},{max_total:1}),user);return judge({checkouts:[closedCheckout(o,CART)],reference:hash(o)})})
// gereserveerde namen
const hid=hash(b64(['s','max_total',1]))
for(const nm of ['_sd','...',['_sd'],['...']]){const d=b64(['s',nm,[hid]]);show('disclosure-naam '+JSON.stringify(nm)+' in payee',()=>fullRaw(RO,{...PO,payee:{id:'m1',_sd:[hash(d)]}},[],[d]))
 show('disclosure-naam '+JSON.stringify(nm)+' in cnf open',()=>fullRaw({...RO,cnf:{jwk:jwk(agent),_sd:[hash(d)]}},PO,[d]))}
show('klare "..." sleutel in payee',()=>fullRaw(RO,{...PO,payee:{id:'m1','...':hid}}))
show('klare "..." in open cnf',()=>fullRaw({...RO,cnf:{jwk:jwk(agent),'...':hid}},PO))
// geneste onbekende velden
show('payment_amount.max_total',()=>full({payItem:{payment_amount:{amount:100,currency:'USD',max_total:1}}}))
show('allowed payee met max_amount 5',()=>full({cons:[{type:'payment.allowed_payees',allowed:[{id:'m1',max_amount:5}]}]}))
show('allowed instrument met max_amount 5',()=>full({cons:[{type:'payment.allowed_payment_instruments',allowed:[{id:'i1',max_amount:5}]}]}))
show('cnf.max_total',()=>full({rootItem:{cnf:{jwk:jwk(agent),max_total:1}}}))
// extra delegate_payload
show('2e item tekst, open',()=>full({rootDp:['max_total 1']}))
show('2e item lijst, open',()=>full({rootDp:[[{max_total:1}]]}))
show('2e item lijst, betaling',()=>full({payDp:[[{max_total:1}]]}))
show('2e item verborgen, open',()=>full({rootDp:[{'...':hid}]}))
{const e=element({vct:'mandate.checkout.open.1',constraints:[],cnf:{jwk:jwk(agent)},iat:NOW-100,exp:NOW+3600});
 for(const [n,x] of [['verborgen',{'...':hid}],['lijst',[{max_total:1}]]]){const o=raw('example+sd-jwt',[e.ref,x],[e.disclosure],user);show('checkout 2e item '+n,()=>judge({checkouts:[closedCheckout(o,CART)],reference:hash(o)}))}}
show('header crit+exp open',()=>full({rootHdr:{crit:['exp'],exp:1}}))
function show(name, run) {
  test(`never PASS: ${name}`, () => {
    let r
    try { r = run() } catch (e) { r = { verdict: 'THROW', reasons: [e.message] } }
    assert.ok(r.verdict === 'FAIL' || r.verdict === 'NOT_MEASURED', `${r.verdict} ${r.reasons.join(' | ')}`)
  })
}
test('the same bundle without anything hidden is PASS', () => {
  const r = full()
  assert.equal(r.verdict, 'PASS', r.reasons.join(' | '))
})

// A known field name with an object in it.
const NESTED = { max_total: 1 }
show('payee.name holds a rule', () => full({ payItem: { payee: { id: 'm1', name: NESTED } } }))
show('allowed entry name holds a rule', () => full({ cons: [{ type: 'payment.allowed_payees', allowed: [{ id: 'm1', name: NESTED }] }] }))
show('instrument type holds a rule', () => full({ cons: [{ type: 'payment.allowed_payment_instruments', allowed: [{ id: 'i1', type: NESTED }] }] }))
show('frequency holds a rule', () => full({ cons: [{ type: 'payment.agent_recurrence', frequency: NESTED }] }))
show('payee is text', () => full({ payItem: { payee: 'max_total 1' } }))
show('transaction_id holds a rule', () => full({ payItem: { transaction_id: NESTED } }))
show('hidden entry under aud', () => full({ rootExtra: { aud: { allowed: [{ '...': hid }] } } }))
for (const [name, value] of [['x5c', ['abc']], ['x5u', 'https://example.org/c'], ['x5t', 'abc'], ['x5t#S256', 'abc']]) {
  test(`a key with ${name} stays PASS`, () => {
    const r = full({ rootItem: { cnf: { jwk: { ...jwk(agent), [name]: value }, kid: 'k1' } } })
    assert.equal(r.verdict, 'PASS', r.reasons.join(' | '))
  })
}
