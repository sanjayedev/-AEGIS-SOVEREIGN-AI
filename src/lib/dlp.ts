export interface RedactionResult {
  text: string;
  counts: Record<string, number>;
  total: number;
}

const DLP_RULES: Array<[string, RegExp]> = [
  ['API_KEY', /\b(?:sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-zA-Z0-9-]{16,})\b/g],
  ['SECRET', /(password|passwd|api[_-]?key|secret|token)\s*[:=]\s*['"]?([^\s'";,]{6,})/gi],
  ['EMAIL', /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g],
  ['IPV4', /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g],
  ['PHONE', /(?<!\w)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)/g],
  ['SSN', /\b\d{3}-\d{2}-\d{4}\b/g],
  ['PAN', /\b[A-Z]{5}\d{4}[A-Z]\b/g],
];

export function redactSensitiveText(text: string): RedactionResult {
  const counts: Record<string, number> = {};
  let redacted = text;

  for (const [label, regex] of DLP_RULES) {
    if (label === 'SECRET') {
      redacted = redacted.replace(regex, (full, _key: string, secretVal: string) => {
        counts[label] = (counts[label] ?? 0) + 1;
        const idx = full.lastIndexOf(secretVal);
        if (idx === -1) return `[REDACTED:${label}]`;
        return `${full.slice(0, idx)}[REDACTED:${label}]${full.slice(idx + secretVal.length)}`;
      });
    } else {
      redacted = redacted.replace(regex, () => {
        counts[label] = (counts[label] ?? 0) + 1;
        return `[REDACTED:${label}]`;
      });
    }
  }

  const total = Object.values(counts).reduce((sum, val) => sum + val, 0);
  return { text: redacted, counts, total };
}

export function scanSensitiveEntities(text: string): Record<string, number> {
  return redactSensitiveText(text).counts;
}
