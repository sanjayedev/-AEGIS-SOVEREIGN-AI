import compressorRaw from '../../sample_docs/compressor_safety_review.txt?raw';
import incidentRaw from '../../sample_docs/cloud_incident_postmortem.md?raw';
import vendorDpaRaw from '../../sample_docs/vendor_dpa_review.txt?raw';
import type { AuthUser, ModelId, ModelOption, VaultDocument, ViewKey } from '../types';
import { decorateDemoDoc, type DemoStoredDoc } from './demoEngine';

export const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
export const ALLOWED_EXTENSIONS = ['pdf', 'txt', 'md', 'csv'] as const;
export const ACCEPTED_UPLOADS = '.pdf,.txt,.md,.csv';

export const VIEW_LABELS: Record<ViewKey, string> = {
  workspace: 'Workbench',
  risks: 'Risk register',
  documents: 'Knowledge vault',
  audit: 'Audit trail',
  models: 'Model registry',
};

export const SUGGESTED_QUESTIONS = [
  'Identify critical safety and security risks',
  'Draft an approval memo',
  'List unresolved action items and owners',
  'Summarize readiness across active documents',
];

export const DEFAULT_MODEL_ID: ModelId = 'qwen2.5:7b';

export const MODEL_CATALOG: ModelOption[] = [
  {
    id: 'qwen2.5:7b',
    title: 'Qwen 2.5 7B',
    copy: 'Document reasoning, risk extraction and controlled drafting.',
    size: '4.7 GB',
    lane: 'Text',
    route: 'Document risk analysis',
  },
  {
    id: 'qwen2.5vl:7b',
    title: 'Qwen2.5-VL 7B',
    copy: 'Scanned drawings, P&ID diagrams, charts and visual inspection.',
    size: '5.4 GB',
    lane: 'Vision',
    route: 'Visual inspection',
  },
  {
    id: 'deepseek-coder:6.7b',
    title: 'DeepSeek Coder 6.7B',
    copy: 'Internal code review, incident scripts and secure generation.',
    size: '3.8 GB',
    lane: 'Code',
    route: 'Code analysis',
  },
];

export function modelById(modelId?: string | null): ModelOption {
  const model = MODEL_CATALOG.find((entry) => entry.id === modelId);
  const fallback = MODEL_CATALOG.find((entry) => entry.id === DEFAULT_MODEL_ID);
  if (!fallback) throw new Error('Default model is missing from the registry.');
  return model ?? fallback;
}

export const DEMO_CORPUS: DemoStoredDoc[] = [
  decorateDemoDoc('demo-p4107', 'compressor_safety_review.txt', 'P-4107 Compressor Safety Review', compressorRaw, '9a4f1e2c8b7d30124e8a6f5b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d'),
  decorateDemoDoc('demo-inc041', 'cloud_incident_postmortem.md', 'INC-2026-041 Auth Token Replay', incidentRaw, '4c8e2a1f9b6d03475e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e'),
  decorateDemoDoc('demo-dpa-helios', 'vendor_dpa_review.txt', 'Helios Analytics Vendor DPA', vendorDpaRaw, '7d2b5c8e1a9f40632b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a'),
];

export const DEMO_DOCUMENTS: VaultDocument[] = DEMO_CORPUS.map((entry) => entry.doc);

export const DEMO_DOCUMENT: VaultDocument = DEMO_DOCUMENTS[0] as VaultDocument;

/** Stand-in operator for the published static demo, where no local vault server exists. */
export const DEMO_USER: AuthUser = {
  id: 'demo-operator',
  name: 'Demo Operator',
  username: 'demo',
};
