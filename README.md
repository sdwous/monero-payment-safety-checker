# Monero Payment-Request Safety Checker (prototype)

Free, open-source (MIT), **100% client-side** checker built as the public
prototype for a Monero CCS proposal by @sdwous. Paste a `monero:` URI,
address, or suspicious payment-request message and get plain-language checks
before you pay. Nothing is transmitted, logged, or stored — verify it:
open devtools → Network, then run a check; zero requests. The page also
ships a strict CSP (`default-src 'self'`).

## What it checks (prototype)

- **Address validation** — Monero Base58 block decoding, prefix, and
  Keccak-256 checksum; standard / integrated / subaddress;
  mainnet / testnet / stagenet. A one-character mutation is rejected.
- **`monero:` URI parsing** — per-field display (address, `tx_amount`,
  `recipient_name`, `tx_description`, `tx_payment_id`), unknown-parameter
  and malformed-parameter warnings.
- **Amount sanity** — zero, >12 decimal places, mismatch vs. an expected
  amount, decimal-comma vs decimal-point confusion.
- **Scam patterns** in pasted text — seed/key solicitation,
  giveaway/doubling, fake-support urgency, guaranteed-profit claims, and a
  do-not-share warning if the text looks like a seed phrase.
- **Lookalike comparison** — character-level diff against a known-good
  address, computed locally.

A clean result is worded “no problems found in these checks” — never
“this payment is safe”. The tool holds no keys, connects to no wallet, and
cannot send funds.

## Run

Open `index.html` in any browser (works offline), or serve the folder
statically. Zero runtime dependencies.

## Tests

```sh
node --test
```

Covers Keccak-256 vectors, a known mainnet address, one-character mutation
rejection, all 9 network/type prefixes, URI parsing, amount warnings,
scam-pattern positives/negatives, and lookalike diffs. CI runs the suite
on every push.

## Roadmap (CCS proposal)

Milestone 1: this prototype hardened + deployed, episodes 1–3.
Milestone 2: expanded scam/lookalike rules, fuzz-style mutation tests,
threat-model note, episodes 4–6.
Milestone 3: v1.0, EN+ID docs, accessibility/mobile pass, episodes 7–9
(Bahasa Indonesia, English subtitles).

## Disclosure

Built with AI assistance; all code and tests are public for review.
Episode scripts/captions will likewise be published openly. This is
original educational content, not a translation.
