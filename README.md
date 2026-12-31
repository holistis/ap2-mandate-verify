# ap2-mandate-verify

An independent conformance checker for Google/FIDO's AP2 (Agent Payments
Protocol): given a signed payment mandate and the payments executed under
it, does each payment actually conform to the rules the mandate set, and did
the money that moved stay inside them.

## Why

[google-agentic-commerce/AP2#402](https://github.com/google-agentic-commerce/AP2/issues/402)
is a long-running thread where several independent projects (AER-1, AMEP,
Correctover, and others) propose and compare ways to verify an AP2 payment
mandate without trusting the agent, the merchant, or the payment processor's
word for it. Two of them, [AER-1](https://github.com/zambodotdev/aer1-kit)
and [AMEP](https://github.com/stafordtituss/amep), already joined their two
verdict columns on the same SHA-256-pinned AP2 SDK fixtures and published the
result. This project adds its own column, written independently from the AP2
specification itself (the published SDK source, not any other verifier's
interpretation of it), and joins it against AMEP's column the same way.

## The core idea: the mandate decides, never the record

A payment's own signed chain proves who authorized what, and the processor's
receipt proves whether money actually moved. Neither proves the payment
stayed inside the rules the mandate set. This verifier always re-derives
that judgment itself: it recomputes cumulative spend from the bundle's own
receipts rather than trusting any caller-supplied running total, matches
payees and amounts against the mandate's own constraints, and never reports
a payment as conforming just because its signature is valid. This mirrors
the same principle [agent-receipt-verify](https://github.com/holistis/agent-receipt-verify)
and [sponsored-recommendation-vectors](https://github.com/holistis/sponsored-recommendation-vectors)
use in their own domains, applied here to AP2's mandate/receipt pair.

## What it checks

Given a bundle (a root open-payment-mandate SD-JWT, one or more
delegation-chain closed-payment presentations under it, the processor's
receipts and, for `payment.reference`, the checkout chains), for each payment:

1. Verifies every hop's ES256 signature and every selective-disclosure
   digest, independently (see `src/sdjwt.mjs`, written from
   [AP2's SD-JWT source](https://github.com/google-agentic-commerce/AP2/tree/main/code/sdk/python/ap2/sdk/sdjwt),
   not copied from it). A disclosure that was sent but whose digest does not
   recompute is treated as tampering, not as "simply not disclosed."
2. Recomputes the payment's stable reference
   (`SHA-256(closed_mandate_issuer_jwt)`, the same scheme AP2's own SDK
   documents) and looks it up in the bundle's receipts itself, rather than
   trusting a receipt's own claimed link.
3. Evaluates the mandate's own constraints against the payment:
   `amount_range`, `allowed_payees`, `allowed_payment_instruments`, and
   `budget` (cumulative over the successful receipts under the same open
   mandate, never from a supplied running total). An amount that is not a
   non-negative integer is a `FAIL`. Values the open mandate presets (payee,
   amount, instrument, execution date) must be the values paid. A closed
   mandate signed after the mandate's `exp` (the earliest in the chain, plus
   the SDK's 300 seconds of clock skew) is a `FAIL`; a receipt signed after
   it, or no signed time at all, is `NOT_MEASURED`. The clock is the signed
   time in the bundle, not the day you run this.
4. Flags a second settlement of the identical closed mandate (identical in
   what is signed, however the signature is spelled) as a violation in its own
   right, regardless of whether its individual fields look fine.
5. Reports `NOT_MEASURED`, not a guess, when a payment's own receipt is
   missing, when its status is neither `Success` nor `Error`, when the processor signed more
   `Success` receipts for it than the mandate was presented (different
   `payment_id`), or when an earlier payment's unresolved receipt makes this
   payment's cumulative budget genuinely unknowable. A chain with unverified text
   after its last tilde is a `FAIL`.
6. Never answers `PASS` over a rule it did not apply. A constraint it does not
   evaluate (such as `payment.execution_date`, `payment.allowed_pisps` or an
   unknown type), a `payment.reference` without a verified checkout, the `frequency` of a recurring payment (from the second
   payment on, unless it is `ON_DEMAND`), a limit it cannot read, a list of
   constraints that is missing, a delegation between the open mandate and the
   payment, or a part of the open mandate that was not disclosed gives
   `NOT_MEASURED`, unless something else already makes it a
   `FAIL`. The same holds for a claim or field this verifier does not know, for
   claims hidden at the top of the signed token, and for every budget when the
   bundle holds a `Success` receipt that no readable chain accounts for. An `nbf`
   after the time the agent signed is a `FAIL`; after the processor's time only,
   `NOT_MEASURED`. A declined payment is a `PASS` whatever the
   mandate says, because nothing was paid. Not checked: a JSON key written twice
   (the last one counts), a preset payee beyond its `id`, the expiry inside the
   merchant's checkout JWT, and presented checkouts when the open payment mandate
   carries no `payment.reference`. Entries of an allow-list are the exception to the disclosure rule:
   leaving one out only narrows what is allowed. Earlier versions could answer
   `PASS` in these cases, often without saying so, and checked neither expiry
   nor preset values other than the payee.
7. Never lets the order of the chains or receipts in the file decide a
   verdict, because nobody signs that order. A payment counts as earlier only
   when a signed time (closed mandate or receipt) says so and none says the
   opposite. If payments that are not ordered that way cross a limit only
   when counted together, each of them is `NOT_MEASURED`.
8. Evaluates `payment.reference` as the SDK does: the constraint's
   `conditional_transaction_id` must be the sd-hash of the user's open checkout
   mandate under which this payment's checkout was made. The bundle presents
   that as `checkouts: ["<open checkout>~~<closed checkout>~"]`, the format of
   AMEP's `sdk-bundles-v2.json`. A chain counts only when the user signed the
   open checkout, the agent it names signed the closed one, the hop binding
   holds, `checkout_hash` is the hash of `checkout_jwt` and equals the payment's
   `transaction_id` (the second binding, which AMEP requires too), and, if the
   trust file has a `merchantJwk`, the merchant signed the JWT. No such chain is
   `NOT_MEASURED`; a chain under another open checkout is a `FAIL`; the same
   cart under both is `NOT_MEASURED`. `exp` and `nbf` of the checkout mandates
   are applied like those of the payment mandate.

   What this does not check: the open checkout mandate's own constraints (line
   items, allowed merchants), so a `PASS` does not say the cart held what the
   user asked for; anything inside `checkout_jwt` (amount, currency, payee
   against the payment); the merchant's signature when no `merchantJwk` is
   trusted; `aud` and `nonce` of either chain; and whether one checkout was paid
   by two different closed payment mandates. A bundle that leaves out the
   checkout can only turn a `FAIL` on the reference into `NOT_MEASURED`, never
   into `PASS`.

## Run it

```sh
npm test
npm run join
node bin/verify-ap2-bundle.mjs <bundle.json> <trust.json>
```

The verifier's exit code is 0 only when every payment is `PASS`: 1 means at
least one `FAIL`, 3 means no `FAIL` but at least one `NOT_MEASURED`, 2 means
wrong usage.

No dependencies beyond Node's standard library and `node:crypto`.

## Result against the published fixtures

`npm test` runs 138 cases, among them 19 known-answer bundles (8 from the AP2 SDK
itself, 11 synthetic edge cases, both from
[stafordtituss/amep](https://github.com/stafordtituss/amep)'s pinned
fixtures), 9 mutation cases, and unit tests for the constraint engine and
the SD-JWT layer, the checkout reference, every multi-payment bundle in every order of its chains and
receipts, inputs built to slip a payment past the verifier, and the order
logic against brute force on 2000 random bundles.

`npm run join` joins this verifier's own verdicts against AMEP's published
column, on bundle name and payment index, the same way AER-1 and AMEP
joined theirs: **25 payment rows, 18 agree, 7 diverge, 0 unjoinable.** Every
divergence has a named cause, not an unexplained gap:

- **Three "redeemed twice" bundles (6 of the 7 rows):** AMEP records one
  verdict for the whole mandate ("violated", because it was redeemed a
  second time); this project records one verdict per execution (first
  `PASS`, second `FAIL`). Same fact, a different reporting unit.
- **`s8-altered-amount` (1 row):** both verifiers catch the tampered
  disclosure. AMEP's vocabulary calls that `unresolved` with a missing
  `signature` gap; this project calls it `FAIL` via
  `chain_verification_failed`. Same finding, different words for "the
  record itself cannot be trusted."
The two `sdk-budget` payments used to differ. Both mandates and both receipts
carry the same signed second, and this project reports both as `NOT_MEASURED`.
Since [stafordtituss/amep#272](https://github.com/stafordtituss/amep/pull/272)
(pinned here at commit `e01b57af`) AMEP reads them as `unresolved` with the
ordering named as missing, so the two rows now agree. The gap was found by
lifst-coder ([amep#255](https://github.com/stafordtituss/amep/issues/255)); an
earlier version of this project had the same one.

## Fixtures

`fixtures/SHA256SUMS` pins the three files this project checks against:
`sdk-bundles.json` and `bundles.json` (the AP2-SDK-produced and synthetic
test bundles), and `amep-verdicts.json` (AMEP's own published verdict
column, used only for the join in `npm run join`, never as a source for
this project's own verification rules).

## What this does not show

- **Not every signed byte is judged.** `pisp` and `risk_data` are free-form and
  are not looked into. Extra JWT header fields (other than `crit`, which is
  refused) and extra fields on a processor receipt are ignored. A checkout with
  no signed time at all has no time window to test.
- **Not an AP2 compliance certification.** This checks one open-source
  implementation's own rules against its own published fixtures. It is not
  endorsed by, or affiliated with, Google, the AP2 project, or the FIDO
  Alliance.
- **Not a settlement guarantee.** A `PASS` verdict means the payment's
  signed chain and its processor receipt together show a payment that
  stayed inside the mandate's constraints. It says nothing about whether
  the processor's own settlement rail is honest; see
  agent-receipt-verify's and sponsored-recommendation-vectors' own
  "what this does not show" sections for the same limit stated in their
  domains.
- **`agent_recurrence` is reported as a gap whenever it would need
  cross-bundle history this verifier was not given.** None of the 19
  published fixtures exercise it; `evaluateAgentRecurrence` and its tests
  in `test/constraints.test.mjs` are this project's own coverage for it,
  not a claim that the fixtures proved it.
- **A receipt's `status: Success` is trusted for the whole amount, because
  the receipt has nowhere to say otherwise.** AP2's `payment_receipt.json`
  schema carries no amount or currency field, only `status`, `iss`, `iat`,
  `reference`, `payment_id` and two confirmation IDs. This verifier takes
  the executed amount entirely from the mandate chain's own
  `payment_amount`; a processor that settled a different amount, honestly
  or not, has no field in the receipt to say so, and this verifier has no
  code path that would read one if it existed. `test/receipt-amount-gap.test.mjs`
  demonstrates this both empirically (across every receipt this repository
  ships) and constructively (a receipt that discloses a different settled
  amount changes nothing). The same gap is named, for AMEP's own AP2
  profile, in AMEP's own `LIMITS.md`, under "Outside AMEP".
- **An amount field alone would not be enough either.** babyblueviper1
  ([AP2#424 comment](https://github.com/google-agentic-commerce/AP2/issues/424#issuecomment-8037333862))
  published a receipt that keeps a processor-asserted `expected_amount`
  apart from an independently chain-read `observed_amount`, then pointed
  out a sharper case: a receipt whose self-reported amount agrees with the
  mandate still passes a naive check, even when the amount an independent
  source observed is different. `test/receipt-amount-gap.test.mjs`'s third
  test demonstrates this. Catching it needs the amount's source, not just
  the amount, as a required field; AP2 has neither yet.
- **A signed time is not proof of execution order.** The agent signs the
  mandate's time and the processor the receipt's time. This verifier only
  refuses to order payments when those two disagree; it cannot tell whether
  both are honest.
- **Divergences from AMEP are not a ranking.** Where the two columns differ
  it is because they answer different questions or use different words for
  the same fact, stated above; neither column is being called wrong here.
