export interface SecretMatch {
  ruleId: string;
  /** [start, end) in the scanned text. */
  index: number;
  /** A redacted preview of the match (never the full secret). */
  preview: string;
}

export interface ScanOptions {
  /** Shannon entropy threshold (bits/char) for generic high-entropy detection. */
  entropyThreshold?: number;
  /** Minimum length for generic high-entropy candidates. */
  minEntropyLength?: number;
  /** Extra named patterns. */
  rules?: Array<{ id: string; pattern: RegExp }>;
}

interface Rule {
  id: string;
  pattern: RegExp;
}

/** High-signal, vendor-specific patterns (deterministic across languages). */
export const KNOWN_RULES: Rule[] = [
  { id: "AWS_ACCESS_KEY", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: "GITHUB_TOKEN", pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g },
  { id: "SLACK_TOKEN", pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: "GOOGLE_API_KEY", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "PRIVATE_KEY_BLOCK", pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g },
  { id: "JWT", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { id: "STRIPE_KEY", pattern: /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { id: "BEARER_AUTH", pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/gi },
];

/** Shannon entropy in bits per character of a string. */
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / s.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function redact(s: string): string {
  if (s.length <= 8) return "*".repeat(s.length);
  return `${s.slice(0, 4)}${"*".repeat(Math.min(12, s.length - 8))}${s.slice(-4)}`;
}

/**
 * Scan text for secrets. Deterministic: known-rule matches are reported in
 * position order; generic high-entropy runs are added when they aren't already
 * covered by a known rule.
 */
export function scan(text: string, options: ScanOptions = {}): SecretMatch[] {
  const threshold = options.entropyThreshold ?? 4.5;
  const minLen = options.minEntropyLength ?? 20;
  const rules = [...KNOWN_RULES, ...(options.rules ?? [])];
  const matches: SecretMatch[] = [];
  const covered: Array<[number, number]> = [];

  for (const rule of rules) {
    // clone regex with global flag to avoid lastIndex state
    const re = new RegExp(rule.pattern.source, rule.pattern.flags.includes("g") ? rule.pattern.flags : `${rule.pattern.flags}g`);
    let m: RegExpExecArray | null = re.exec(text);
    while (m !== null) {
      const start = m.index;
      const end = start + m[0].length;
      matches.push({ ruleId: rule.id, index: start, preview: redact(m[0]) });
      covered.push([start, end]);
      m = re.exec(text);
    }
  }

  // Generic high-entropy candidates: token-ish runs
  const tokenRe = /[A-Za-z0-9_\-+/=.]{20,}/g;
  let t: RegExpExecArray | null = tokenRe.exec(text);
  while (t !== null) {
    const start = t.index;
    const end = start + t[0].length;
    const overlaps = covered.some(([cs, ce]) => start < ce && end > cs);
    if (!overlaps && shannonEntropy(t[0]) >= threshold && t[0].length >= minLen) {
      matches.push({ ruleId: "HIGH_ENTROPY", index: start, preview: redact(t[0]) });
    }
    t = tokenRe.exec(text);
  }

  return matches.sort((a, b) => a.index - b.index);
}
