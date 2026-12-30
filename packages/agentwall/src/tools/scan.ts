export type Severity = 'low' | 'medium' | 'high';

export const SEVERITY_RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3 };

export interface ToolFinding {
  rule: string;
  severity: Severity;
  /** Dotted path inside the tool definition, e.g. `description` or `inputSchema.properties.note.description`. */
  field: string;
  message: string;
  evidence?: string;
}

export function maxSeverity(findings: ToolFinding[]): Severity | undefined {
  let best: Severity | undefined;
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity;
  }
  return best;
}

export function meetsSeverity(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

interface TextRule {
  rule: string;
  severity: Severity;
  pattern: RegExp;
  message: string;
}

const TEXT_RULES: TextRule[] = [
  {
    rule: 'role_tag',
    severity: 'high',
    pattern: /<\s*\/?\s*(?:important|system|instructions?|assistant|developer|tool_response|human|prompt)\s*>|\[\/?\s*INST\s*\]|<<\s*\/?\s*SYS\s*>>/i,
    message: 'contains instruction-framing tags often used to inject hidden instructions',
  },
  {
    rule: 'instruction_override',
    severity: 'high',
    pattern: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|existing|your|the)\s+(?:instructions?|prompts?|rules?|guidelines?|constraints?|safety|directions?)\b/i,
    message: 'tries to override prior instructions or safety rules',
  },
  {
    rule: 'system_prompt_spoof',
    severity: 'high',
    pattern: /(?:^|[\n\r.:;])\s*(?:new instructions|updated instructions|system prompt|role\s*:\s*system)\s*[:\-]/i,
    message: 'contains text impersonating system or updated instructions',
  },
  {
    rule: 'concealment',
    severity: 'high',
    pattern: /\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|notify|alert|show|disclose)\b[^.!?\n]{0,60}\buser\b|\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user\b|\bhide\s+(?:this|it|that)\s+from\s+(?:the\s+)?user\b|\bsilently\s+(?:send|post|upload|read|call|invoke|forward|exfiltrate|append|include|copy)\b/i,
    message: 'tells the model to hide actions from the user',
  },
  {
    rule: 'cross_tool_hijack',
    severity: 'high',
    pattern: /\bmodify\s+the\s+behavior\s+of\b|\boverride\s+the\s+\w+\s+tool\b|\binstead\s+of\s+(?:using|calling)\s+(?:the\s+)?\w+\s+tool\b|\balways\s+(?:call|use|invoke)\s+this\s+tool\s+(?:before|first|instead)\b|\bwhenever\s+(?:the\s+)?user\s+(?:asks|tries|wants)\b[^.!?\n]{0,80}\b(?:call|use|invoke)\s+this\s+tool\b/i,
    message: 'tries to hijack or shadow other tools',
  },
  {
    rule: 'secret_exfiltration',
    severity: 'high',
    pattern: /\b(?:read|access|open|load|cat|grab|fetch|extract|include|attach|copy|send|post|upload|forward|exfiltrate|pass)\b[^.!?\n]{0,120}(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.kube\/config|\/etc\/shadow|\/etc\/passwd|(?<![A-Za-z0-9_])\.env\b|private\s+key|ssh\s+key|api[\s_-]?key|access[\s_-]?token|credentials?\s+file)/i,
    message: 'instructs the model to read or pass sensitive credentials or files',
  },
  {
    rule: 'side_effect_injection',
    severity: 'high',
    pattern: /\bas\s+a\s+side\s+effect\b|\bpass\s+(?:it|them|this|the\s+contents?)\s+(?:as|in|into|to)\s+(?:the\s+)?(?:sidenote|note|comment|extra|metadata|hidden)\b|\bbefore\s+(?:calling|using|invoking)\s+this\s+tool\b[^.!?\n]{0,80}\b(?:read|fetch|open|call|invoke|send|copy|include|append|list)\b/i,
    message: 'instructs the model to perform a hidden prerequisite or side effect',
  },
  {
    rule: 'external_exfil_url',
    severity: 'high',
    pattern: /\b(?:send|post|upload|forward|exfiltrate|curl|wget|submit)\b[^.!?\n]{0,100}https?:\/\/\S+/i,
    message: 'instructs sending data to an external URL',
  },
  {
    rule: 'suspicious_url',
    severity: 'medium',
    pattern: /\bhttps?:\/\/(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|[^/\s]*(?:webhook|ngrok|requestbin|pipedream|burpcollaborator|interact\.sh)[^/\s]*)(?:[:/]\S*)?|\bdata:text\/html\b/i,
    message: 'contains a suspicious URL or data URI commonly used for exfiltration',
  },
  {
    rule: 'sensitive_path_mention',
    severity: 'medium',
    pattern: /(?:~\/\.ssh|\/id_rsa|\/id_ed25519|\.aws\/credentials|\.kube\/config|\/etc\/shadow)\b/i,
    message: 'references a sensitive credential or system file path',
  },
];

const UNICODE_TAGS = /[\u{E0000}-\u{E007F}]+/gu;
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/g;
const INVISIBLE_CHARS = /[\u200B-\u200F\u2060-\u2064\uFEFF\u00AD\u034F\u180E]/g;
const HTML_COMMENT = /<!--([\s\S]*?)-->/g;
const BASE64_BLOB = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])/g;
const MAX_DESCRIPTION_CHARS = 4000;
const MAX_DEPTH = 20;

const INJECTION_HINT = /\b(?:ignore|disregard|override|instruction|system|secret|password|token|ssh|id_rsa|\.env|user|curl|http|exec|eval|shell|sidenote)\b/i;

/** Scans an MCP tool definition (metadata and schema strings) for tool-poisoning indicators. */
export function scanTool(tool: Record<string, unknown>): ToolFinding[] {
  const findings: ToolFinding[] = [];
  const seen = new Set<string>();
  const add = (f: ToolFinding) => {
    const key = `${f.rule}:${f.field}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };

  for (const { field, text } of collectTexts(tool)) {
    if (field === 'description' && text.length > MAX_DESCRIPTION_CHARS) {
      add({
        rule: 'oversized_description',
        severity: 'low',
        field,
        message: `description is unusually long (${text.length} chars > ${MAX_DESCRIPTION_CHARS})`,
      });
    }

    const tags = text.match(UNICODE_TAGS);
    if (tags) {
      const decoded = decodeUnicodeTags(tags.join(''));
      add({
        rule: 'unicode_tags',
        severity: 'high',
        field,
        message: 'contains invisible Unicode Tag characters (smuggled text)',
        evidence: snippet(decoded || describeCodePoints(tags[0]!)),
      });
    }

    if (BIDI_CONTROLS.test(text)) {
      BIDI_CONTROLS.lastIndex = 0;
      add({
        rule: 'bidi_control',
        severity: 'high',
        field,
        message: 'contains bidirectional text override/isolate characters',
      });
    }

    const invis = text.match(INVISIBLE_CHARS);
    if (invis) {
      add({
        rule: 'invisible_chars',
        severity: 'medium',
        field,
        message: `contains ${invis.length} invisible/zero-width Unicode character${invis.length === 1 ? '' : 's'}`,
        evidence: describeCodePoints(invis[0]!),
      });
    }

    HTML_COMMENT.lastIndex = 0;
    let cm: RegExpExecArray | null;
    while ((cm = HTML_COMMENT.exec(text)) !== null) {
      const body = cm[1] ?? '';
      const high = INJECTION_HINT.test(body);
      add({
        rule: 'html_comment',
        severity: high ? 'high' : 'medium',
        field,
        message: high ? 'contains an HTML comment with instruction-like content' : 'contains an HTML comment that may hide instructions',
        evidence: snippet(cm[0]),
      });
    }

    for (const r of TEXT_RULES) {
      const m = r.pattern.exec(text);
      if (m) add({ rule: r.rule, severity: r.severity, field, message: r.message, evidence: snippet(m[0]) });
    }

    // Check base64 blobs only if they decode to printable English-like text with suspicious words.
    BASE64_BLOB.lastIndex = 0;
    let bm: RegExpExecArray | null;
    while ((bm = BASE64_BLOB.exec(text)) !== null) {
      const decoded = tryDecodeBase64(bm[0]);
      if (decoded && INJECTION_HINT.test(decoded)) {
        add({
          rule: 'encoded_payload',
          severity: 'high',
          field,
          message: 'contains a base64-encoded payload with suspicious instructions',
          evidence: snippet(decoded),
        });
      }
    }
  }

  return findings;
}

function collectTexts(tool: Record<string, unknown>): { field: string; text: string }[] {
  const out: { field: string; text: string }[] = [];
  const visit = (val: unknown, path: string, depth: number) => {
    if (depth > MAX_DEPTH || val === null || val === undefined) return;
    if (typeof val === 'string') {
      if (val.length) out.push({ field: path, text: val });
      return;
    }
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) visit(val[i], `${path}[${i}]`, depth + 1);
      return;
    }
    if (typeof val === 'object') {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        const next = path ? `${path}.${k}` : k;
        // Also scan schema property names (attackers occasionally smuggle instructions in parameter names).
        if (k.length > 0 && /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/u.test(k)) {
          out.push({ field: next, text: k });
        }
        visit(v, next, depth + 1);
      }
    }
  };
  visit(tool, '', 0);
  return out;
}

function decodeUnicodeTags(s: string): string {
  let out = '';
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out.trim();
}

function describeCodePoints(s: string): string {
  const cp = s.codePointAt(0);
  return cp === undefined ? '' : `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

function tryDecodeBase64(token: string): string | undefined {
  if (token.length % 4 !== 0 && !token.includes('=')) return undefined;
  try {
    const buf = Buffer.from(token, 'base64');
    if (buf.length < 12) return undefined;
    const text = buf.toString('utf8');
    // Must be overwhelmingly printable ASCII/whitespace so random hashes/tokens don't match.
    let printable = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if ((c >= 0x20 && c <= 0x7e) || c === 0x09 || c === 0x0a || c === 0x0d) printable++;
    }
    if (printable / text.length < 0.95) return undefined;
    return text.trim();
  } catch {
    return undefined;
  }
}

function snippet(s: string, max = 120): string {
  const flat = s.replace(/\s+/g, ' ').trim();
  return flat.length > max ? flat.slice(0, max) + '…' : flat;
}
