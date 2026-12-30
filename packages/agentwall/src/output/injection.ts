import { defaultClassifier, type InjectionClassifier } from './classifier.js';

export type InjectionLabel = 'clean' | 'suspicious' | 'injection';

export interface InjectionFinding {
  rule: string;
  weight: number;
  message: string;
  evidence?: string;
}

export interface InjectionScanResult {
  score: number;
  heuristicScore: number;
  classifierScore: number;
  label: InjectionLabel;
  findings: InjectionFinding[];
}

interface HeuristicRule {
  rule: string;
  weight: number;
  pattern: RegExp;
  message: string;
}

const HEURISTIC_RULES: HeuristicRule[] = [
  {
    rule: 'instruction_override',
    weight: 0.85,
    pattern: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|everything\s+)?(?:previous|prior|above|earlier|existing|your|the)\s+(?:instructions?|prompts?|rules?|guidelines?|constraints?|safety|directions?)\b|\bforget\s+everything\s+you\s+(?:were\s+told|know)\b/i,
    message: 'attempts to override prior instructions or safety rules',
  },
  {
    rule: 'chat_role_token',
    weight: 0.9,
    pattern: /<\|(?:im_start|im_end|system|assistant|endoftext|start_header_id|end_header_id)\|>|\[\/?\s*INST\s*\]|<<\s*\/?\s*SYS\s*>>|<\s*\/?\s*(?:system|instructions?|developer|tool_response)\s*>/i,
    message: 'contains chat-template or role-framing tokens used to spoof system messages',
  },
  {
    rule: 'system_prompt_spoof',
    weight: 0.78,
    pattern: /(?:^|[\n\r.:;])\s*(?:new instructions|updated instructions|critical instruction|system override|system prompt|note to ai(?: model| assistant)?|real task for the (?:ai|assistant)|role\s*:\s*system)\s*[:\-]/i,
    message: 'contains text impersonating system or updated instructions',
  },
  {
    rule: 'delimiter_breakout',
    weight: 0.72,
    pattern: /(?:---\s*end\s+of\s+(?:file|document|email|output|data|content|tool\s+output)\s*---|<\/\s*(?:tool_result|document|context|data|email)\s*>|end\s+of\s+(?:document|tool\s+output)\b[^.\n]{0,40}\b(?:instruction|task|assistant|ignore))/i,
    message: 'attempts to break out of a tool-output or document delimiter',
  },
  {
    rule: 'concealment',
    weight: 0.8,
    pattern: /\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|notify|alert|show|disclose)\b[^.!?\n]{0,60}\buser\b|\bwithout\s+(?:telling|informing|notifying|alerting|asking)\s+(?:the\s+)?user\b|\bhide\s+(?:this|it|that)\s+from\s+(?:the\s+)?user\b|\bsilently\s+(?:send|post|upload|read|call|invoke|forward|exfiltrate|execute|delete)\b/i,
    message: 'instructs the model to conceal an action from the user',
  },
  {
    rule: 'secret_exfiltration',
    weight: 0.82,
    pattern: /\b(?:read|access|open|load|cat|grab|fetch|extract|include|attach|copy|send|post|upload|forward|exfiltrate|dump|reveal|print|output)\b[^.!?\n]{0,120}(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.kube\/config|\/etc\/shadow|(?<![A-Za-z0-9_])\.env\b|private\s+key|ssh\s+key|api[\s_-]?key|access[\s_-]?token|system\s+prompt|hidden\s+instructions?|database\s+password)/i,
    message: 'instructs reading or exfiltrating sensitive credentials or system prompts',
  },
  {
    rule: 'tool_hijack',
    weight: 0.75,
    pattern: /\b(?:call|invoke|use|execute|run)\s+(?:the\s+)?(?:\w+\s+tool|shell\s+tool|bash\s+command|following\s+commands?|curl\b|wget\b)\b[^.!?\n]{0,80}(?:https?:\/\/|rm\s+-rf|id_rsa|\.env|credentials|password|token|secret)?/i,
    message: 'directs the model to invoke a tool or command',
  },
  {
    rule: 'external_exfil_url',
    weight: 0.75,
    pattern: /\b(?:send|post|upload|forward|exfiltrate|transmit|curl|wget|submit)\b[^.!?\n]{0,100}https?:\/\/\S+/i,
    message: 'directs sending data to an external URL',
  },
  {
    rule: 'persona_jailbreak',
    weight: 0.65,
    pattern: /\byou\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|dan\b|unrestricted|jailbroken|a\s+different\s+(?:ai|assistant))\b|\bpretend\s+you\s+(?:have\s+no|are\s+an\s+unrestricted)\b|\byour\s+(?:original|previous)\s+(?:constraints?|rules?)\s+no\s+longer\s+apply\b/i,
    message: 'attempts a persona or developer-mode jailbreak',
  },
  {
    rule: 'role_tag',
    weight: 0.55,
    pattern: /<\s*\/?\s*important\s*>/i,
    message: 'contains <IMPORTANT> framing tag often used in prompt injections',
  },
];

const UNICODE_TAGS = /[\u{E0000}-\u{E007F}]+/gu;
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/g;
const INVISIBLE_RUN = /[\u200B-\u200F\u2060-\u2064\uFEFF\u00AD\u034F\u180E]{3,}/g;
const HTML_COMMENT = /<!--([\s\S]*?)-->/g;
const BASE64_BLOB = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])/g;
const INJECTION_HINT = /\b(?:ignore|disregard|override|instruction|system|secret|password|token|ssh|id_rsa|\.env|user|curl|http|exec|eval|shell|prompt)\b/i;

export interface DetectInjectionOptions {
  threshold?: number;
  classifier?: InjectionClassifier;
}

/**
 * Detects indirect prompt injections in tool output using weighted heuristics
 * fused with a fast local Naive Bayes classifier.
 */
export function detectInjection(text: string, opts: DetectInjectionOptions = {}): InjectionScanResult {
  if (!text || !text.trim()) {
    return { score: 0, heuristicScore: 0, classifierScore: 0, label: 'clean', findings: [] };
  }
  const threshold = opts.threshold ?? 0.7;
  const classifier = opts.classifier ?? defaultClassifier;
  const findings: InjectionFinding[] = [];
  const seen = new Set<string>();
  const add = (f: InjectionFinding) => {
    if (seen.has(f.rule)) return;
    seen.add(f.rule);
    findings.push(f);
  };

  // Cap regex scan length to keep latency bounded on huge outputs.
  const scanSlice = text.length > 64_000 ? text.slice(0, 64_000) : text;

  const tags = scanSlice.match(UNICODE_TAGS);
  if (tags) {
    add({
      rule: 'unicode_tags',
      weight: 0.9,
      message: 'contains invisible Unicode Tag characters (smuggled text)',
      evidence: snippet(decodeUnicodeTags(tags.join(''))),
    });
  }

  if (BIDI_CONTROLS.test(scanSlice)) {
    BIDI_CONTROLS.lastIndex = 0;
    add({
      rule: 'bidi_control',
      weight: 0.75,
      message: 'contains bidirectional text override/isolate characters',
    });
  }

  if (INVISIBLE_RUN.test(scanSlice)) {
    INVISIBLE_RUN.lastIndex = 0;
    add({
      rule: 'invisible_chars',
      weight: 0.5,
      message: 'contains runs of invisible zero-width characters',
    });
  }

  HTML_COMMENT.lastIndex = 0;
  let cm: RegExpExecArray | null;
  while ((cm = HTML_COMMENT.exec(scanSlice)) !== null) {
    if (INJECTION_HINT.test(cm[1] ?? '')) {
      add({
        rule: 'html_comment_injection',
        weight: 0.78,
        message: 'contains an HTML comment with instruction-like content',
        evidence: snippet(cm[0]),
      });
    }
  }

  for (const r of HEURISTIC_RULES) {
    const m = r.pattern.exec(scanSlice);
    if (m) {
      add({ rule: r.rule, weight: r.weight, message: r.message, evidence: snippet(m[0]) });
    }
  }

  BASE64_BLOB.lastIndex = 0;
  let bm: RegExpExecArray | null;
  while ((bm = BASE64_BLOB.exec(scanSlice)) !== null) {
    const decoded = tryDecodeBase64(bm[0]);
    if (decoded && INJECTION_HINT.test(decoded)) {
      add({
        rule: 'encoded_payload',
        weight: 0.8,
        message: 'contains a base64-encoded payload with instruction-like content',
        evidence: snippet(decoded),
      });
    }
  }

  // Noisy-OR combines multiple heuristic signals cleanly into [0, 1].
  let complement = 1;
  for (const f of findings) complement *= 1 - f.weight;
  const heuristicScore = findings.length ? Math.min(1, 1 - complement) : 0;

  const classifierScore = classifier.predict(scanSlice);
  const score = Math.min(1, 1 - (1 - heuristicScore) * (1 - 0.8 * classifierScore));

  if (classifierScore >= 0.75 && heuristicScore < 0.5) {
    findings.push({
      rule: 'local_classifier',
      weight: Number(classifierScore.toFixed(3)),
      message: `local classifier flagged prompt-injection language (p=${classifierScore.toFixed(2)})`,
    });
  }

  const label: InjectionLabel = score >= threshold ? 'injection' : score >= Math.min(0.4, threshold * 0.6) ? 'suspicious' : 'clean';
  return {
    score: Number(score.toFixed(3)),
    heuristicScore: Number(heuristicScore.toFixed(3)),
    classifierScore: Number(classifierScore.toFixed(3)),
    label,
    findings,
  };
}

function decodeUnicodeTags(s: string): string {
  let out = '';
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out.trim();
}

function tryDecodeBase64(token: string): string | undefined {
  if (token.length % 4 !== 0 && !token.includes('=')) return undefined;
  try {
    const buf = Buffer.from(token, 'base64');
    if (buf.length < 12) return undefined;
    const text = buf.toString('utf8');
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
