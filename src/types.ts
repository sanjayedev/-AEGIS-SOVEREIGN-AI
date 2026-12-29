export type ViewKey = 'workspace' | 'risks' | 'documents' | 'audit' | 'models';

export type MessageRole = 'agent' | 'user';

export type EngineMode =
  | 'presentation'
  | 'local-bm25'
  | 'ollama'
  | 'browser-demo'
  | 'safe-demo-fallback';

export type ModelId = 'qwen2.5:7b' | 'qwen2.5vl:7b' | 'deepseek-coder:6.7b';

export type ModelLane = 'Text' | 'Vision' | 'Code';

export type ThemeMode = 'dark' | 'light';

export interface ModelOption {
  id: ModelId;
  title: string;
  copy: string;
  size: string;
  lane: ModelLane;
  route: string;
}

export interface AuthUser {
  id: string;
  name: string;
  username: string;
}

export interface AuthSession {
  token: string;
  user: AuthUser;
}

export interface HealthStatus {
  status: string;
  ollama: boolean;
  installed_models?: string[];
  network_egress: string;
  mode?: EngineMode;
  encryption_cipher?: string;
  chain_valid?: boolean;
  chain_head?: string;
  documents?: number;
  audit_events?: number;
}

export interface VaultDocument {
  id: string;
  filename: string;
  title: string;
  chunks: number;
  created_at: string;
  pages?: number;
  size_bytes?: number;
  type?: string;
  status?: string;
  sha256?: string;
  cipher?: string;
  volatile?: boolean;
  sensitive_count?: number;
  sensitive_breakdown?: Record<string, number>;
  finding_count?: number;
  high_risk_count?: number;
}

export interface RiskFinding {
  id: string;
  severity: 'high' | 'medium' | 'low';
  raw_severity: string;
  text: string;
  owner: string;
  due: string;
  document: string;
  document_id?: string;
  filename?: string;
}

export interface RiskRegister {
  findings: RiskFinding[];
  summary: {
    total: number;
    high: number;
    medium: number;
    low: number;
    documents_scanned: number;
  };
}

export interface DocumentDetail extends VaultDocument {
  content: string;
  redacted_content: string;
  findings: RiskFinding[];
  blob_verified: boolean | null;
}

export interface AuditEvent {
  id?: number;
  timestamp: string;
  action: string;
  resource: string;
  result: string;
  prev_hash?: string;
  hash?: string;
  meta?: Record<string, unknown>;
}

export interface AuditVerification {
  valid: boolean;
  checked: number;
  chain_head: string;
  broken_at_id: number | null;
  reason: string;
}

export interface Citation {
  document_id?: string;
  document: string;
  filename?: string;
  location: string;
  score?: number;
  coverage?: number;
  matched_terms?: string[];
  snippet?: string;
  sha256?: string;
}

export interface RedactionSummary {
  enabled: boolean;
  total: number;
  breakdown: Record<string, number>;
}

export interface StageTimings {
  policy_ms: number;
  retrieval_ms: number;
  dlp_ms: number;
  inference_ms: number;
  audit_ms: number;
  total_ms: number;
}

export interface ChatResponse {
  answer: string;
  model: string;
  route: string;
  citations: Citation[];
  elapsed_ms: number;
  mode: EngineMode;
  egress_bytes: number;
  loopback_bytes?: number;
  grounding_score?: number;
  redacted?: RedactionSummary;
  timings?: StageTimings;
  chain_head?: string;
}

export interface ChatMessage {
  id: string;
  role: MessageRole;
  content: string;
  citations?: Citation[];
  route?: string;
  model?: string;
  elapsedMs?: number;
  egressBytes?: number;
  groundingScore?: number;
  redacted?: RedactionSummary;
  timings?: StageTimings;
  chainHead?: string;
  mode?: EngineMode;
  isPending?: boolean;
  isError?: boolean;
}

export interface TraceStep {
  label: string;
  title: string;
  detail: string;
  duration?: string;
  status: 'complete' | 'running' | 'standby';
}
