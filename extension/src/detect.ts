import { Detection } from './types';

const RULES: Record<string, RegExp> = {
  aws_key:     /\bAKIA[0-9A-Z]{16}\b/g,
  openai:      /\bsk-[A-Za-z0-9_-]{20,}\b/g,
  github:      /\bghp_[A-Za-z0-9]{36}\b/g,
  private_key: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  jwt:         /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  env_line:    /^(?:[A-Z0-9_]*(?:PASS|PASSWORD|SECRET|TOKEN|KEY|URI|URL)[A-Z0-9_]*)\s*=\s*['"]?([^\s'"\r\n]+)['"]?$/gim,
  email:       /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  et_phone:    /(?:\+251|0)[79]\d{8}\b/g,
  fayda:       /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}(?:[\s-]?\d{4})?\b/g,
};

const FAYDA_CONTEXT = /\b(fayda|fin|fan|fcn|national\s*id|id\s*no|id\s*number)\b/i;

export function detect(text: string): Detection[] {
  const raw: Detection[] = [];

  for (const [type, pattern] of Object.entries(RULES)) {
    const regex = new RegExp(pattern.source, pattern.flags);
    let match: RegExpExecArray | null;

    while ((match = regex.exec(text)) !== null) {
      const value = match;
      const start = match.index;
      const end = start + value.length;

      if (type === 'fayda') {
        const ctxStart = Math.max(0, start - 35);
        const ctxEnd = Math.min(text.length, end + 35);
        if (!FAYDA_CONTEXT.test(text.slice(ctxStart, ctxEnd))) continue;
      }

      raw.push({ type, start, end, value });
    }
  }

  // Sort & deduplicate overlapping ranges (keep wider match)
  raw.sort((a, b) => a.start - b.start || b.end - a.end);
  const clean: Detection[] = [];
  let lastEnd = -1;
  for (const item of raw) {
    if (item.start >= lastEnd) {
      clean.push(item);
      lastEnd = item.end;
    }
  }
  return clean;
}
