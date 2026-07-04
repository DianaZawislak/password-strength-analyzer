# Password Strength Analyzer

A terminal-styled password strength analyzer built as a single self-contained
React component. It computes entropy live from the actual character space
you're typing in, estimates crack times under several attack scenarios, gives
variety/length feedback, and checks the password against known breaches via
the [Have I Been Pwned](https://haveibeenpwned.com/) range API — without ever
sending the password itself anywhere.

The whole thing lives in [`src/PasswordAnalyzer.jsx`](src/PasswordAnalyzer.jsx),
has no dependencies beyond React, and is written to be dropped straight into
another app (e.g. a Next.js portfolio) — it already starts with `'use client'`.

## Features

- **Live entropy calculation** — recalculates on every keystroke and shows
  the actual math (character pool, length, formula) behind the number.
- **Crack time estimates** — four attack scenarios across online and offline
  contexts, from a rate-limited login form up to an offline GPU cracking farm.
- **Variety & length feedback** — a checklist of what the password does and
  doesn't have (lowercase, uppercase, digits, symbols, minimum/recommended
  length), plus warnings for repeated or sequential character runs.
- **Breach check (k-anonymity)** — checks the password against the
  HaveIBeenPwned Pwned Passwords database without ever revealing the full
  password or its full hash to the network.
- **Debounced, resilient network calls** — the breach check is debounced
  (600ms) and cancels in-flight requests as you keep typing; network errors
  are shown inline instead of breaking the rest of the UI.
- **Dark, terminal/retro aesthetic** — styled entirely with an embedded
  `<style>` block scoped under a `psa-` prefix, so it won't collide with a
  host app's global styles.

## How it works

### Entropy

The analyzer detects which character classes are present in the password —
lowercase, uppercase, digits, symbols, and "other" (anything outside
printable ASCII, as a rough stand-in for extended/unicode alphabets) — and
sums their pool sizes to get `R`, the size of the guessable character space.
Entropy in bits is:

```
H = L * log2(R)
```

where `L` is the password length and `R` is the combined pool size. This is
a standard brute-force/worst-case entropy estimate: it doesn't try to model
dictionary words or common patterns (that's a much harder problem, solved by
tools like zxcvbn) — it tells you how large the search space is if an
attacker has to brute-force every combination of the character types you
used.

### Crack time

For a given entropy `H`, the expected number of guesses to find the password
(on average, an attacker finds it halfway through the space) is `2^(H-1)`.
Dividing by an assumed guess rate gives a time estimate. Four rates are shown:

| Scenario | Rate | Represents |
|---|---|---|
| Online, rate-limited | ~100/hour | A login form with sane throttling/lockout |
| Online, no rate limit | ~10/second | A login form with weak or no throttling |
| Offline, slow hash | ~10⁴/second | Password hashed with bcrypt/scrypt/argon2 |
| Offline, fast hash | ~10¹⁰/second | Unsalted fast hash cracked on GPUs |

These rates are commonly-cited orders of magnitude, not a guarantee about any
specific attacker's hardware — treat the results as relative indicators, not
precise predictions. The math is done in log10-space so very high-entropy
passphrases don't overflow into `Infinity`.

### Breach check via k-anonymity

Checking "has this password leaked before" against a database of billions of
breached passwords normally means sending the password (or its hash) to a
third party — which would defeat the purpose of a privacy-respecting tool.
Instead, this uses the same k-anonymity model as the HaveIBeenPwned API:

1. The password is hashed with SHA-1, entirely in the browser, using the
   native WebCrypto API (`crypto.subtle.digest`).
2. Only the **first 5 characters** of the resulting hash (the prefix) are
   sent to the HaveIBeenPwned range API.
3. The API returns every breached password's hash suffix that shares that
   5-character prefix — typically several hundred candidates.
4. The full hash is compared against that list **locally, in the browser**.
   If a match is found, the response also includes how many times that
   password has appeared in known breaches.

Because only a 5-character hash prefix ever leaves the device, the API
operator can't feasibly determine which specific password you checked — it
only knows that it was one of the (typically 400-800) passwords sharing that
prefix.

## Privacy

- The password is **never logged, persisted, or stored** anywhere — not in
  `localStorage`, not in application state beyond the current render, and not
  in any console output.
- The password itself **never leaves the browser**. The only network request
  this component makes is the HIBP range lookup, which contains a 5-character
  hash prefix and nothing else.
- All entropy, crack-time, and feedback calculations run entirely client-side.

## Running locally

```bash
npm install
npm run dev
```

Then open the printed local URL. `npm run build` produces a production
build; `npm run preview` serves it locally.

## Using this component elsewhere

Copy `src/PasswordAnalyzer.jsx` into your project and render it:

```jsx
import PasswordAnalyzer from './PasswordAnalyzer';

export default function Page() {
  return <PasswordAnalyzer />;
}
```

It has no props, no external CSS files, and no dependencies beyond React —
the `'use client'` directive at the top of the file is already in place for
Next.js App Router usage.
