import type { StageTimings, TraceStep } from '../types';
import { routeForPrompt } from './format';

export function initialTrace(dlpEnabled = true): TraceStep[] {
  return [
    { label: 'Policy gate', title: 'Vault boundary armed', detail: 'Scoped owner isolation', status: 'standby' },
    { label: 'Router', title: 'Ready to classify', detail: 'Task policy online', status: 'standby' },
    { label: 'DLP gate', title: dlpEnabled ? 'Masking active' : 'Masking bypassed', detail: 'PII & secret scanner', status: 'standby' },
    { label: 'Retrieval', title: 'BM25 index standby', detail: 'Selected sources only', status: 'standby' },
    { label: 'Inference', title: 'Awaiting request', detail: 'Zero outbound egress', status: 'standby' },
  ];
}

export function runningTrace(question: string, sourceCount: number, dlpEnabled: boolean, route?: string): TraceStep[] {
  return [
    { label: 'Policy gate', title: 'Session verified', detail: 'Owner-scoped query', status: 'complete' },
    { label: 'Router', title: route || routeForPrompt(question), detail: 'Task policy matched', status: 'complete' },
    { label: 'DLP gate', title: dlpEnabled ? 'Scanning sensitive tokens' : 'Bypassed by operator', detail: 'Pre-inference check', status: 'running' },
    { label: 'Retrieval', title: 'Ranking BM25 passages', detail: `${sourceCount || 1} source window`, status: 'running' },
    { label: 'Inference', title: 'Queued locally', detail: '0 external API calls', status: 'standby' },
  ];
}

export function completeTrace(params: {
  route: string;
  model: string;
  citations: number;
  elapsedMs: number;
  groundingScore?: number;
  redactedCount?: number;
  dlpEnabled?: boolean;
  timings?: StageTimings;
}): TraceStep[] {
  const { route, model, citations, elapsedMs, groundingScore, redactedCount = 0, dlpEnabled = true, timings } = params;
  return [
    {
      label: 'Policy gate',
      title: 'Owner scope enforced',
      detail: 'Authenticated local session',
      duration: timings ? `${timings.policy_ms} ms` : undefined,
      status: 'complete',
    },
    {
      label: 'Router',
      title: route,
      detail: `${model} selected`,
      status: 'complete',
    },
    {
      label: 'DLP gate',
      title: dlpEnabled ? `${redactedCount} ${redactedCount === 1 ? 'entity' : 'entities'} masked` : 'Bypassed by operator',
      detail: dlpEnabled ? 'Redacted pre-inference' : 'Raw context used',
      duration: timings ? `${timings.dlp_ms} ms` : undefined,
      status: 'complete',
    },
    {
      label: 'Retrieval',
      title: `${citations} passage${citations === 1 ? '' : 's'} ranked`,
      detail: groundingScore !== undefined ? `Grounding ${groundingScore}%` : 'Local BM25 index',
      duration: timings ? `${timings.retrieval_ms} ms` : undefined,
      status: 'complete',
    },
    {
      label: 'Inference',
      title: 'Response audited',
      detail: 'SHA-256 chain appended',
      duration: `${timings?.total_ms ?? elapsedMs} ms`,
      status: 'complete',
    },
  ];
}
