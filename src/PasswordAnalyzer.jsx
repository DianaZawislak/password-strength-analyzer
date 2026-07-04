'use client';

import { useState, useEffect, useMemo, useRef, useCallback } from 'react';

/* ---------------------------------------------------------------------- */
/* Entropy math                                                           */
/* ---------------------------------------------------------------------- */

// Character classes considered when estimating the size of the guess space.
// "other" is a rough stand-in for anything outside printable ASCII
// (accented letters, CJK, emoji, ...) since a precise alphabet size for
// arbitrary unicode input isn't well-defined.
const CHAR_CLASSES = [
  { key: 'lower', label: 'lowercase letters', size: 26, test: (c) => /[a-z]/.test(c) },
  { key: 'upper', label: 'uppercase letters', size: 26, test: (c) => /[A-Z]/.test(c) },
  { key: 'digit', label: 'digits', size: 10, test: (c) => /[0-9]/.test(c) },
  { key: 'symbol', label: 'symbols', size: 33, test: (c) => /[\x20-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]/.test(c) },
  { key: 'other', label: 'other / unicode', size: 100, test: (c) => c.codePointAt(0) > 126 },
];

function calcEntropy(password) {
  const chars = Array.from(password);
  const present = CHAR_CLASSES.filter((cls) => chars.some(cls.test));
  const poolSize = present.reduce((sum, cls) => sum + cls.size, 0);
  const length = chars.length;
  const bits = poolSize > 0 && length > 0 ? length * Math.log2(poolSize) : 0;
  return { bits, poolSize, length, present };
}

function strengthLabel(bits) {
  if (bits === 0) return { label: 'EMPTY', level: 0 };
  if (bits < 28) return { label: 'VERY WEAK', level: 1 };
  if (bits < 36) return { label: 'WEAK', level: 2 };
  if (bits < 60) return { label: 'FAIR', level: 3 };
  if (bits < 128) return { label: 'STRONG', level: 4 };
  return { label: 'VERY STRONG', level: 5 };
}

/* ---------------------------------------------------------------------- */
/* Crack time estimation                                                  */
/* ---------------------------------------------------------------------- */

// Guess rates are rough, commonly-cited orders of magnitude, not a promise
// about any particular attacker's hardware.
const SCENARIOS = [
  { key: 'online-throttled', label: 'Online, rate-limited', detail: '~100 guesses / hour', group: 'online', rate: 100 / 3600 },
  { key: 'online-unthrottled', label: 'Online, no rate limit', detail: '~10 guesses / second', group: 'online', rate: 10 },
  { key: 'offline-slow', label: 'Offline, salted+slow hash', detail: '~10⁴ guesses / second (bcrypt/scrypt/argon2)', group: 'offline', rate: 1e4 },
  { key: 'offline-fast', label: 'Offline, fast hash / GPU farm', detail: '~10¹⁰ guesses / second', group: 'offline', rate: 1e10 },
];

const TIME_UNITS = [
  { name: 'seconds', seconds: 1 },
  { name: 'minutes', seconds: 60 },
  { name: 'hours', seconds: 3600 },
  { name: 'days', seconds: 86400 },
  { name: 'months', seconds: 2629800 },
  { name: 'years', seconds: 31557600 },
  { name: 'centuries', seconds: 3155760000 },
];

const YEAR_SECONDS = 31557600;

// Works in log10-space so absurdly large entropies (long passphrases) never
// overflow a double into Infinity.
function formatCrackTime(bits, guessesPerSecond) {
  if (bits <= 0) return 'instantly';

  const log10Seconds = (bits - 1) * Math.log10(2) - Math.log10(guessesPerSecond);

  if (log10Seconds < -3) return 'instantly';
  if (log10Seconds > 15) {
    const log10Years = log10Seconds - Math.log10(YEAR_SECONDS);
    return `~10^${Math.round(log10Years)} years`;
  }

  const seconds = Math.pow(10, log10Seconds);
  let chosen = TIME_UNITS[0];
  for (const unit of TIME_UNITS) {
    if (seconds >= unit.seconds) chosen = unit;
  }
  const value = seconds / chosen.seconds;
  const displayValue = value >= 100 ? Math.round(value).toLocaleString() : value.toPrecision(2);
  return `${displayValue} ${chosen.name}`;
}

/* ---------------------------------------------------------------------- */
/* Variety / length feedback                                             */
/* ---------------------------------------------------------------------- */

function buildFeedback(password) {
  const chars = Array.from(password);
  const length = chars.length;

  const checks = [
    { key: 'length12', label: 'At least 12 characters', pass: length >= 12 },
    { key: 'length8', label: 'At least 8 characters (minimum)', pass: length >= 8 },
    { key: 'lower', label: 'Contains lowercase letters', pass: /[a-z]/.test(password) },
    { key: 'upper', label: 'Contains uppercase letters', pass: /[A-Z]/.test(password) },
    { key: 'digit', label: 'Contains digits', pass: /[0-9]/.test(password) },
    { key: 'symbol', label: 'Contains symbols', pass: chars.some(CHAR_CLASSES.find((c) => c.key === 'symbol').test) },
  ];

  const hasRepeatRun = /(.)\1\1/.test(password);
  const hasSequence = hasSequentialRun(chars);

  return {
    checks,
    warnings: [
      hasRepeatRun && 'Contains a repeated character run (e.g. "aaa")',
      hasSequence && 'Contains a sequential run (e.g. "abc" or "123")',
    ].filter(Boolean),
  };
}

function hasSequentialRun(chars, runLength = 3) {
  for (let i = 0; i <= chars.length - runLength; i++) {
    let ascending = true;
    let descending = true;
    for (let j = 1; j < runLength; j++) {
      const diff = chars[i + j].codePointAt(0) - chars[i + j - 1].codePointAt(0);
      if (diff !== 1) ascending = false;
      if (diff !== -1) descending = false;
    }
    if (ascending || descending) return true;
  }
  return false;
}

/* ---------------------------------------------------------------------- */
/* HaveIBeenPwned k-anonymity breach check                               */
/* ---------------------------------------------------------------------- */

async function sha1Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-1', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

function useDebouncedValue(value, delayMs) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setDebounced(value), delayMs);
    return () => clearTimeout(id);
  }, [value, delayMs]);
  return debounced;
}

/* ---------------------------------------------------------------------- */
/* Component                                                              */
/* ---------------------------------------------------------------------- */

export default function PasswordAnalyzer() {
  const [password, setPassword] = useState('');
  const [reveal, setReveal] = useState(false);
  const [breach, setBreach] = useState({ status: 'idle' });

  const debouncedPassword = useDebouncedValue(password, 600);
  const abortRef = useRef(null);

  useEffect(() => {
    if (abortRef.current) abortRef.current.abort();

    if (!debouncedPassword) {
      setBreach({ status: 'idle' });
      return;
    }

    const controller = new AbortController();
    abortRef.current = controller;
    setBreach({ status: 'checking' });

    (async () => {
      try {
        const hash = await sha1Hex(debouncedPassword);
        const prefix = hash.slice(0, 5);
        const suffix = hash.slice(5);

        const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
          signal: controller.signal,
          headers: { 'Add-Padding': 'true' },
        });
        if (!res.ok) throw new Error(`HIBP responded with ${res.status}`);

        const body = await res.text();
        const line = body.split('\n').find((l) => l.startsWith(suffix));

        setBreach(
          line ? { status: 'breached', count: parseInt(line.split(':')[1], 10) } : { status: 'safe' }
        );
      } catch (err) {
        if (err.name === 'AbortError') return;
        setBreach({ status: 'error' });
      }
    })();

    return () => controller.abort();
  }, [debouncedPassword]);

  const entropy = useMemo(() => calcEntropy(password), [password]);
  const strength = useMemo(() => strengthLabel(entropy.bits), [entropy.bits]);
  const feedback = useMemo(() => buildFeedback(password), [password]);

  const handleChange = useCallback((e) => setPassword(e.target.value), []);

  return (
    <div className="psa-root">
      <style>{STYLES}</style>

      <div className="psa-window">
        <div className="psa-titlebar">
          <span className="psa-dot psa-dot-red" />
          <span className="psa-dot psa-dot-yellow" />
          <span className="psa-dot psa-dot-green" />
          <span className="psa-titletext">password-analyzer.sh</span>
        </div>

        <div className="psa-body">
          <label className="psa-label" htmlFor="psa-analyzer-field">
            <span className="psa-prompt">guest@analyzer:~$</span> analyze password
          </label>
          <div className="psa-input-row">
            <input
              id="psa-analyzer-field"
              name="psa-analyzer-field"
              className="psa-input"
              type={reveal ? 'text' : 'password'}
              value={password}
              onChange={handleChange}
              placeholder="type a password..."
              autoComplete="off"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              data-lpignore="true"
              data-1p-ignore="true"
              data-bwignore="true"
              data-form-type="other"
            />
            <button
              type="button"
              className="psa-toggle"
              onClick={() => setReveal((v) => !v)}
              aria-label={reveal ? 'Hide password' : 'Show password'}
            >
              {reveal ? '[hide]' : '[show]'}
            </button>
          </div>

          <StrengthMeter strength={strength} bits={entropy.bits} />

          <EntropySection entropy={entropy} />

          <CrackTimeSection bits={entropy.bits} />

          <FeedbackSection feedback={feedback} />

          <BreachSection breach={breach} hasPassword={password.length > 0} />

          <PrivacyNote />
        </div>
      </div>
    </div>
  );
}

function StrengthMeter({ strength, bits }) {
  return (
    <div className="psa-section">
      <div className="psa-meter-row">
        <span>strength:</span>
        <span className={`psa-strength-label psa-level-${strength.level}`}>{strength.label}</span>
        <span className="psa-dim">({bits.toFixed(1)} bits)</span>
      </div>
      <div className="psa-meter-track">
        <div
          className={`psa-meter-fill psa-level-${strength.level}`}
          style={{ width: `${Math.min(100, (strength.level / 5) * 100)}%` }}
        />
      </div>
    </div>
  );
}

function EntropySection({ entropy }) {
  const poolFormula = entropy.present.map((c) => `${c.label}(${c.size})`).join(' + ') || '—';
  return (
    <div className="psa-section">
      <div className="psa-section-title"># entropy</div>
      <pre className="psa-mathblock">
{`pool R  = ${poolFormula}
        = ${entropy.poolSize || 0}
length L = ${entropy.length}
H = L * log2(R)
  = ${entropy.length} * log2(${entropy.poolSize || 0})
  = ${entropy.bits.toFixed(2)} bits`}
      </pre>
    </div>
  );
}

function CrackTimeSection({ bits }) {
  const online = SCENARIOS.filter((s) => s.group === 'online');
  const offline = SCENARIOS.filter((s) => s.group === 'offline');
  return (
    <div className="psa-section">
      <div className="psa-section-title"># estimated crack time (average case)</div>
      <div className="psa-crack-grid">
        <div className="psa-crack-col">
          <div className="psa-crack-heading">online</div>
          {online.map((s) => (
            <div className="psa-crack-row" key={s.key}>
              <div className="psa-crack-scenario">
                <div>{s.label}</div>
                <div className="psa-dim psa-small">{s.detail}</div>
              </div>
              <div className="psa-crack-time">{formatCrackTime(bits, s.rate)}</div>
            </div>
          ))}
        </div>
        <div className="psa-crack-col">
          <div className="psa-crack-heading">offline</div>
          {offline.map((s) => (
            <div className="psa-crack-row" key={s.key}>
              <div className="psa-crack-scenario">
                <div>{s.label}</div>
                <div className="psa-dim psa-small">{s.detail}</div>
              </div>
              <div className="psa-crack-time">{formatCrackTime(bits, s.rate)}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function FeedbackSection({ feedback }) {
  return (
    <div className="psa-section">
      <div className="psa-section-title"># feedback</div>
      <ul className="psa-checklist">
        {feedback.checks.map((c) => (
          <li key={c.key} className={c.pass ? 'psa-pass' : 'psa-fail'}>
            <span>{c.pass ? '[x]' : '[ ]'}</span> {c.label}
          </li>
        ))}
      </ul>
      {feedback.warnings.length > 0 && (
        <ul className="psa-warnlist">
          {feedback.warnings.map((w) => (
            <li key={w}>! {w}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function BreachSection({ breach, hasPassword }) {
  return (
    <div className="psa-section">
      <div className="psa-section-title"># breach check (haveibeenpwned)</div>
      {!hasPassword && <div className="psa-dim">waiting for input...</div>}
      {hasPassword && breach.status === 'checking' && <div className="psa-dim">checking against breach database...</div>}
      {hasPassword && breach.status === 'safe' && (
        <div className="psa-safe">✓ not found in known breaches</div>
      )}
      {hasPassword && breach.status === 'breached' && (
        <div className="psa-breached">
          ✗ found in {breach.count.toLocaleString()} known breach{breach.count === 1 ? '' : 'es'} — do not use this password
        </div>
      )}
      {hasPassword && breach.status === 'error' && (
        <div className="psa-warn">! could not reach the breach-check service, try again shortly</div>
      )}
    </div>
  );
}

function PrivacyNote() {
  return (
    <div className="psa-privacy">
      <div className="psa-section-title"># privacy</div>
      <p>
        Your password is never transmitted or stored anywhere. Everything above — entropy, crack-time
        estimates, and variety feedback — is computed locally in your browser.
      </p>
      <p>
        The breach check uses{' '}
        <span className="psa-highlight">k-anonymity</span>: your password is hashed with SHA-1 locally
        (via the browser's WebCrypto API), and only the first 5 characters of that hash are sent to the
        HaveIBeenPwned API. The service returns every breached hash suffix sharing that 5-character
        prefix (typically hundreds of them), and the match against your full hash is done locally in
        this browser. The full password and full hash never leave your device.
      </p>
    </div>
  );
}

/* ---------------------------------------------------------------------- */
/* Styles — scoped with a psa- prefix so this drops cleanly into a host   */
/* app without colliding with its global styles.                         */
/* ---------------------------------------------------------------------- */

const STYLES = `
.psa-root {
  --psa-bg: #0a0f0a;
  --psa-panel: #0d140d;
  --psa-fg: #4fff7f;
  --psa-fg-dim: #2f8a52;
  --psa-border: #1e3a26;
  --psa-red: #ff5f5f;
  --psa-yellow: #ffd85f;
  --psa-amber: #ffb84f;
  font-family: 'Courier New', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  color: var(--psa-fg);
  display: flex;
  justify-content: center;
  padding: 24px 12px;
  background: var(--psa-bg);
}

.psa-window {
  width: 100%;
  max-width: 640px;
  background: var(--psa-panel);
  border: 1px solid var(--psa-border);
  border-radius: 6px;
  box-shadow: 0 0 24px rgba(79, 255, 127, 0.08), inset 0 0 60px rgba(0, 0, 0, 0.4);
  overflow: hidden;
}

.psa-titlebar {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 8px 12px;
  background: #101a10;
  border-bottom: 1px solid var(--psa-border);
}

.psa-dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
.psa-dot-red { background: var(--psa-red); }
.psa-dot-yellow { background: var(--psa-yellow); }
.psa-dot-green { background: var(--psa-fg); }

.psa-titletext {
  margin-left: 8px;
  color: var(--psa-fg-dim);
  font-size: 12px;
}

.psa-body {
  padding: 16px;
}

.psa-label {
  display: block;
  font-size: 13px;
  margin-bottom: 6px;
  color: var(--psa-fg-dim);
}

.psa-prompt {
  color: var(--psa-fg);
}

.psa-input-row {
  display: flex;
  gap: 8px;
  margin-bottom: 16px;
}

.psa-input {
  flex: 1;
  background: #050805;
  border: 1px solid var(--psa-border);
  color: var(--psa-fg);
  font-family: inherit;
  font-size: 14px;
  padding: 8px 10px;
  border-radius: 3px;
  outline: none;
  caret-color: var(--psa-fg);
}

.psa-input:focus {
  border-color: var(--psa-fg-dim);
}

.psa-toggle {
  background: transparent;
  border: 1px solid var(--psa-border);
  color: var(--psa-fg-dim);
  font-family: inherit;
  font-size: 12px;
  padding: 0 12px;
  border-radius: 3px;
  cursor: pointer;
}

.psa-toggle:hover {
  color: var(--psa-fg);
  border-color: var(--psa-fg-dim);
}

.psa-section {
  margin-bottom: 18px;
  border-top: 1px dashed var(--psa-border);
  padding-top: 12px;
}

.psa-section-title {
  color: var(--psa-fg-dim);
  font-size: 12px;
  margin-bottom: 8px;
}

.psa-meter-row {
  display: flex;
  align-items: baseline;
  gap: 8px;
  font-size: 13px;
  margin-bottom: 6px;
}

.psa-strength-label {
  font-weight: bold;
  letter-spacing: 0.05em;
}

.psa-dim { color: var(--psa-fg-dim); }
.psa-small { font-size: 11px; }

.psa-meter-track {
  height: 8px;
  background: #081008;
  border: 1px solid var(--psa-border);
  border-radius: 4px;
  overflow: hidden;
}

.psa-meter-fill {
  height: 100%;
  transition: width 150ms ease-out;
}

.psa-level-0, .psa-level-1 { color: var(--psa-red); }
.psa-level-1.psa-meter-fill, .psa-level-0.psa-meter-fill { background: var(--psa-red); }
.psa-level-2 { color: var(--psa-amber); }
.psa-level-2.psa-meter-fill { background: var(--psa-amber); }
.psa-level-3 { color: var(--psa-yellow); }
.psa-level-3.psa-meter-fill { background: var(--psa-yellow); }
.psa-level-4, .psa-level-5 { color: var(--psa-fg); }
.psa-level-4.psa-meter-fill, .psa-level-5.psa-meter-fill { background: var(--psa-fg); }

.psa-mathblock {
  background: #050805;
  border: 1px solid var(--psa-border);
  border-radius: 3px;
  padding: 10px 12px;
  font-size: 12px;
  line-height: 1.5;
  overflow-x: auto;
  color: var(--psa-fg);
  margin: 0;
}

.psa-crack-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}

@media (max-width: 480px) {
  .psa-crack-grid { grid-template-columns: 1fr; }
}

.psa-crack-heading {
  color: var(--psa-fg-dim);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  margin-bottom: 6px;
}

.psa-crack-row {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 8px;
  font-size: 12px;
  padding: 4px 0;
  border-bottom: 1px solid #10200f;
}

.psa-crack-time {
  font-weight: bold;
  white-space: nowrap;
}

.psa-checklist, .psa-warnlist {
  list-style: none;
  padding: 0;
  margin: 0;
  font-size: 13px;
}

.psa-checklist li { padding: 2px 0; }
.psa-pass { color: var(--psa-fg); }
.psa-fail { color: var(--psa-fg-dim); }

.psa-warnlist {
  margin-top: 6px;
  color: var(--psa-amber);
}

.psa-safe { color: var(--psa-fg); font-size: 13px; }
.psa-breached { color: var(--psa-red); font-size: 13px; font-weight: bold; }
.psa-warn { color: var(--psa-amber); font-size: 13px; }

.psa-privacy {
  border-top: 1px dashed var(--psa-border);
  padding-top: 12px;
  font-size: 12px;
  color: var(--psa-fg-dim);
  line-height: 1.5;
}

.psa-privacy p { margin: 0 0 8px; }
.psa-privacy p:last-child { margin-bottom: 0; }

.psa-highlight {
  color: var(--psa-fg);
  font-weight: bold;
}
`;
