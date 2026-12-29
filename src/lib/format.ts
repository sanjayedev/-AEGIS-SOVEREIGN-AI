import type { AuditEvent, ChatResponse } from '../types';
import { DEFAULT_MODEL_ID, DEMO_CORPUS } from './constants';
import { runBrowserBm25Chat } from './demoEngine';

export type FindingSeverity = 'high' | 'medium' | 'low';

export interface Finding {
  id: string;
  severity: FindingSeverity;
  text: string;
}

export interface AnswerBlock {
  id: string;
  kind: 'heading' | 'paragraph' | 'list' | 'findings';
  text?: string;
  items?: string[];
  findings?: Finding[];
}

/** Matches structured review findings across engineering, security & legal docs. */
const FINDING_PATTERN = /^((?:F|SEC|INC|RISK|LEG)-\d+)\s+(CRITICAL|HIGH|MEDIUM|LOW)\s*[:.]\s*(.+)$/i;

export function parseFinding(line: string): Finding | null {
  const match = FINDING_PATTERN.exec(line.trim());
  if (!match) return null;

  const [, id, rawSeverity, text] = match;
  const severity = (rawSeverity ?? '').toLowerCase();

  return {
    id: (id ?? '').toUpperCase(),
    severity: severity === 'medium' ? 'medium' : severity === 'low' ? 'low' : 'high',
    text: text ?? '',
  };
}

export function formatBytes(bytes = 0): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let value = bytes;
  let unit = 0;

  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }

  const rounded = value >= 10 || unit === 0 ? Math.round(value).toString() : value.toFixed(1);
  return `${rounded} ${units[unit]}`;
}

export function formatDate(value?: string): string {
  const date = value ? new Date(value) : new Date();
  if (Number.isNaN(date.getTime())) return 'Just now';
  return date.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatAction(action = ''): string {
  return action
    .toLowerCase()
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function displayTitle(value = ''): string {
  const normalized = value.replace(/_/g, ' ').replace(/\s+/g, ' ').trim();
  return normalized && normalized === normalized.toLowerCase()
    ? normalized.replace(/\b\w/g, (letter) => letter.toUpperCase())
    : normalized;
}

export function userInitials(name = 'Operator'): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return 'OP';
  return parts.map((p) => p[0] ?? '').join('').slice(0, 2).toUpperCase();
}

export function shortHash(hash = ''): string {
  if (!hash) return '—';
  if (hash === 'GENESIS') return 'GENESIS';
  return hash.length > 14 ? `${hash.slice(0, 8)}…${hash.slice(-4)}` : hash;
}

export function fileType(document: { type?: string; filename?: string }): string {
  return (document.type || document.filename?.split('.').pop() || 'TXT').toUpperCase();
}

export function routeForPrompt(prompt: string): string {
  if (/drawing|diagram|image|scan|p&id|chart/i.test(prompt)) return 'Visual inspection';
  if (/code|script|function|bug|sql|regex/i.test(prompt)) return 'Code analysis';
  if (/approval|draft|memo|note|email|policy/i.test(prompt)) return 'Controlled drafting';
  return 'Document risk analysis';
}

export function parseAnswer(value = ''): AnswerBlock[] {
  const blocks: AnswerBlock[] = [];
  let listItems: string[] = [];

  const flushList = () => {
    if (!listItems.length) return;
    const findings = listItems.map(parseFinding);
    if (findings.every((finding): finding is Finding => finding !== null)) {
      blocks.push({ id: `findings-${blocks.length}`, kind: 'findings', findings });
    } else {
      blocks.push({ id: `list-${blocks.length}`, kind: 'list', items: listItems });
    }
    listItems = [];
  };

  value.split(/\r?\n/).forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      flushList();
      return;
    }

    if (trimmed.startsWith('### ')) {
      flushList();
      blocks.push({ id: `heading-${blocks.length}`, kind: 'heading', text: trimmed.slice(4) });
      return;
    }

    if (/^[-•]\s+/.test(trimmed)) {
      listItems.push(trimmed.replace(/^[-•]\s+/, ''));
      return;
    }

    flushList();
    blocks.push({ id: `paragraph-${blocks.length}`, kind: 'paragraph', text: trimmed });
  });

  flushList();
  return blocks;
}

export function csvCell(value: unknown): string {
  const text = String(value ?? '');
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function auditEventsToCsv(events: AuditEvent[]): string {
  const header = ['id', 'timestamp', 'actor', 'action', 'resource', 'result', 'prev_hash', 'hash'];
  const rows = events.map((event) => {
    const actor = event.action === 'DOCUMENT_INDEXED' || event.action === 'DOCUMENT_DELETED'
      ? 'Vault service'
      : 'Secure Operator';
    return [
      event.id ?? '',
      event.timestamp,
      actor,
      formatAction(event.action),
      event.resource,
      event.result,
      event.prev_hash ?? '',
      event.hash ?? '',
    ].map(csvCell).join(',');
  });
  return [header.join(','), ...rows].join('\n');
}

export function demoAnswer(prompt: string, modelId = DEFAULT_MODEL_ID): ChatResponse {
  return runBrowserBm25Chat(prompt, DEMO_CORPUS, modelId, true, 'DEMO');
}
