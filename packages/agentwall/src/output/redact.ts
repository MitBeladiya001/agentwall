export type RedactionCategory = 'secret' | 'pii';

export interface RedactionFinding {
  category: RedactionCategory;
  rule: string;
  count: number;
}

export interface RedactionResult {
  text: string;
  findings: RedactionFinding[];
  changed: boolean;
}

export interface RedactOptions {
  secrets?: boolean;
  pii?: boolean;
}

interface RedactionRule {
  category: RedactionCategory;
  rule: string;
  pattern: RegExp;
  /** Return replacement text, or undefined to skip (e.g. failed Luhn check or placeholder). */
  replace: (match: string, ...groups: string[]) => string | undefined;
}

const placeholder = (rule: string) => `[REDACTED:${rule}]`;

const SECRET_RULES: RedactionRule[] = [
  {
    category: 'secret',
    rule: 'PRIVATE_KEY',
    pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]{16,}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g,
    replace: () => placeholder('PRIVATE_KEY'),
  },
  {
    category: 'secret',
    rule: 'AWS_ACCESS_KEY',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replace: () => placeholder('AWS_ACCESS_KEY'),
  },
  {
    category: 'secret',
    rule: 'AWS_SECRET_KEY',
    pattern: /(aws_secret_access_key\s*[:=]\s*['"]?)([A-Za-z0-9/+=]{40})(['"]?)/gi,
    replace: (_m, prefix, val, suffix) => (looksLikePlaceholder(val!) ? undefined : `${prefix}${placeholder('AWS_SECRET_KEY')}${suffix}`),
  },
  {
    category: 'secret',
    rule: 'ANTHROPIC_KEY',
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    replace: () => placeholder('ANTHROPIC_KEY'),
  },
  {
    category: 'secret',
    rule: 'OPENAI_KEY',
    pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
    replace: () => placeholder('OPENAI_KEY'),
  },
  {
    category: 'secret',
    rule: 'STRIPE_KEY',
    pattern: /\b[sr]k_(?:live|test)_[0-9A-Za-z]{20,}\b/g,
    replace: () => placeholder('STRIPE_KEY'),
  },
  {
    category: 'secret',
    rule: 'GITHUB_TOKEN',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82,})\b/g,
    replace: () => placeholder('GITHUB_TOKEN'),
  },
  {
    category: 'secret',
    rule: 'GITLAB_TOKEN',
    pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
    replace: () => placeholder('GITLAB_TOKEN'),
  },
  {
    category: 'secret',
    rule: 'SLACK_TOKEN',
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replace: () => placeholder('SLACK_TOKEN'),
  },
  {
    category: 'secret',
    rule: 'GOOGLE_API_KEY',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replace: () => placeholder('GOOGLE_API_KEY'),
  },
  {
    category: 'secret',
    rule: 'HF_TOKEN',
    pattern: /\bhf_[A-Za-z0-9]{30,}\b/g,
    replace: () => placeholder('HF_TOKEN'),
  },
  {
    category: 'secret',
    rule: 'NPM_TOKEN',
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
    replace: () => placeholder('NPM_TOKEN'),
  },
  {
    category: 'secret',
    rule: 'PYPI_TOKEN',
    pattern: /\bpypi-[A-Za-z0-9_-]{50,}\b/g,
    replace: () => placeholder('PYPI_TOKEN'),
  },
  {
    category: 'secret',
    rule: 'SENDGRID_KEY',
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    replace: () => placeholder('SENDGRID_KEY'),
  },
  {
    category: 'secret',
    rule: 'JWT',
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replace: () => placeholder('JWT'),
  },
  {
    category: 'secret',
    rule: 'CONNECTION_PASSWORD',
    pattern: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^:\s/@]+:)([^@\s/]{4,})(@)/gi,
    replace: (_m, prefix, pass, suffix) => (looksLikePlaceholder(pass!) ? undefined : `${prefix}${placeholder('CONNECTION_PASSWORD')}${suffix}`),
  },
  {
    category: 'secret',
    rule: 'GENERIC_SECRET',
    pattern: /\b((?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|db[_-]?password|password|passwd|secret[_-]?key)\s*[:=]\s*['"]?)([^\s'"`,;}{<>]{10,})(['"]?)/gi,
    replace: (_m, prefix, val, suffix) => {
      if (looksLikePlaceholder(val!) || looksLikeCodeRef(val!)) return undefined;
      return `${prefix}${placeholder('GENERIC_SECRET')}${suffix}`;
    },
  },
];

const PII_RULES: RedactionRule[] = [
  {
    category: 'pii',
    rule: 'SSN',
    pattern: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    replace: () => placeholder('SSN'),
  },
  {
    category: 'pii',
    rule: 'CREDIT_CARD',
    pattern: /\b(?:\d[ -]?){13,16}\b/g,
    replace: (match) => {
      const digits = match.replace(/\D/g, '');
      if (digits.length < 13 || digits.length > 19 || !luhn(digits)) return undefined;
      return placeholder('CREDIT_CARD');
    },
  },
  {
    category: 'pii',
    rule: 'EMAIL',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replace: (match) => {
      // Skip common non-personal git/version strings or placeholder domains.
      if (/@(?:users\.noreply\.github\.com|example\.com)$/i.test(match)) return undefined;
      return placeholder('EMAIL');
    },
  },
  {
    category: 'pii',
    rule: 'PHONE',
    pattern: /(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)/g,
    replace: () => placeholder('PHONE'),
  },
];

/** Redacts secrets and/or PII in a string without ever returning raw matched values in findings. */
export function redactText(text: string, opts: RedactOptions = { secrets: true, pii: false }): RedactionResult {
  const rules: RedactionRule[] = [];
  if (opts.secrets !== false) rules.push(...SECRET_RULES);
  if (opts.pii === true) rules.push(...PII_RULES);
  if (!rules.length || !text) return { text, findings: [], changed: false };

  let out = text;
  const counts = new Map<string, RedactionFinding>();

  for (const r of rules) {
    r.pattern.lastIndex = 0;
    out = out.replace(r.pattern, (...args) => {
      const match = args[0] as string;
      const groups = args.slice(1, -2) as string[];
      if (match.includes('[REDACTED:')) return match;
      const replacement = r.replace(match, ...groups);
      if (replacement === undefined) return match;
      const prev = counts.get(r.rule);
      if (prev) prev.count++;
      else counts.set(r.rule, { category: r.category, rule: r.rule, count: 1 });
      return replacement;
    });
  }

  return { text: out, findings: [...counts.values()], changed: out !== text };
}

function looksLikePlaceholder(v: string): boolean {
  if (v.startsWith('[REDACTED:')) return true;
  if (/^(?:\*+|x+|0+|your[_-].*|example.*|changeme|placeholder|redacted|none|null|undefined|true|false|dummy.*)$/i.test(v)) return true;
  // Require at least some character diversity so "aaaaaaaaaa" is skipped.
  return new Set(v).size < 4;
}

function looksLikeCodeRef(v: string): boolean {
  return /^(?:process\.env\.|os\.environ|env\.|ctx\.|config\.|this\.|\$\{?)/.test(v);
}

function luhn(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}
