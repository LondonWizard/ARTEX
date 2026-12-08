---
name: logic-and-race
description: Techniques for business-logic, state-machine, race-condition and token-predictability bugs -- the class automated scanners never find and agents skip because nothing "errors". TRIGGER - any feature that moves money, credit, quota, seats, discounts, roles or one-time tokens; any multi-step flow (checkout, refund, upgrade/downgrade, invite, reset, OTP); any endpoint that accepts an idempotency key or a client-supplied amount.
---

# logic-and-race -- bugs where every request is "valid"

Nothing crashes, nothing reflects, every response is 200. The bug is that the SYSTEM ends in a state its owner
would never allow. So start from the invariant, not the request.

## 1. Write the invariants first (one line each)
For every money/credit/limit feature, write what must always hold, e.g.
- balance never goes below zero; a payout never exceeds the balance at request time;
- one coupon is applied once; a total is never below zero; a plan's price is paid before its features unlock;
- a refund/credit is never larger than what was actually paid;
- a one-time token (reset, invite, OTP, share link) is unguessable, single-use, expires, and is bound to its user;
- an idempotency key replays the SAME request of the SAME caller, never another caller's result.
Then try to break each one. A broken invariant with a replayable proof is the finding.

## 2. Techniques (cheap first)
- **Duplicates in arrays**: send the same coupon/item/id twice in one request (`["A","A"]`), or both `code` and `codes`.
- **Negative / zero / huge / fractional amounts**, currency confusion, rounding (0.005), integer overflow.
- **Order of operations**: downgrade before paying the upgrade; cancel after consuming; refund an unpaid invoice;
  reuse a token after the password changed; skip a step by calling the final endpoint directly.
- **Idempotency**: same key + different body; same key from a DIFFERENT user (does it return their cached response?);
  could another user's key ever be visible to you anywhere in the product?
- **Races (TOCTOU)**: check-then-act on balances, single-use tokens, invites, votes, coupon redemption. Fire 20 identical
  requests at once and inspect the END state. In the PoC bundle prove it with a `trials` block (concurrent): the marker
  arm fires the operation n times at once, the control arm fires the SAME operation sequentially; it confirms only when
  the concurrent arm succeeds beyond-chance more often than the sequential one. This is robust where a single assertion
  on a seeded balance is not.
- **Rate limits per request, not per attempt**: GraphQL aliases or batched arrays put 100 OTP/password attempts in one
  HTTP request.
- **Predictable tokens**: collect 5-10 tokens you can mint yourself (reset links, share links, invite codes) with their
  issue times and user ids; look for time, sequence, id or a hash of guessable inputs (md5/sha1 of id + timestamp).
  If you can derive your own, try deriving a victim's from whatever the app reveals about them. Prove it with a `trials`
  block (sequential): the marker arm tries n candidate tokens you derived (index them with `{{trial}}`), the control arm
  tries n random tokens of the same shape; it confirms only when the derived candidates hit and the random ones do not.

## 3. Prove it so anyone can re-find it
Create the state yourself in setup (top up, create the invoice, mint your own token), drive the invariant violation in
steps, assert the impossible END state (negative balance, two redemptions, total <= 0, plan active while unpaid, another
user's cached response), and make the control the same flow without the trick. Never assert a pre-existing balance or id.
For anything timing- or probability-dependent (races, bot-visit XSS, predictable tokens, async effects) use a `trials`
block instead of a single assertion: it repeats both arms and confirms only on a beyond-chance difference, so the proof
survives an independent replay instead of flaking.
