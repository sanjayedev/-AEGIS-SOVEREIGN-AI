import {
  AlertTriangle,
  Check,
  Code2,
  Cpu,
  Download,
  Eye,
  FileJson,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { MODEL_CATALOG } from '../lib/constants';
import { fileType, formatAction, formatBytes, formatDate, shortHash } from '../lib/format';
import type {
  AuditEvent,
  AuditVerification,
  HealthStatus,
  ModelId,
  ModelLane,
  VaultDocument,
} from '../types';
import { Tag } from './Primitives';

const MODEL_ICONS: Record<ModelLane, LucideIcon> = {
  Text: Cpu,
  Vision: Eye,
  Code: Code2,
};

export function DocumentsView({
  documents,
  selectedIds,
  onDeleteDocument,
  onInspectDocument,
  onSelectDocument,
  onUploadClick,
}: {
  documents: VaultDocument[];
  selectedIds: Set<string>;
  onDeleteDocument: (documentId: string) => void;
  onInspectDocument: (documentId: string) => void;
  onSelectDocument: (documentId: string) => void;
  onUploadClick: () => void;
}) {
  return (
    <section className="secondary-view">
      <div className="page-intro">
        <div>
          <span className="section-label">LOCAL KNOWLEDGE</span>
          <h2>Knowledge vault</h2>
          <p>Authenticated on-device documents with SHA-256 fingerprints, DLP entity counts, and raw/redacted inspection.</p>
        </div>
        <button className="primary-action" type="button" onClick={onUploadClick}>
          <Plus size={16} />
          Add document
        </button>
      </div>
      <div className="table-card">
        <table>
          <thead>
            <tr>
              <th>Document</th>
              <th>Cipher / Hash</th>
              <th>PII</th>
              <th>Risks</th>
              <th>Chunks</th>
              <th>Added</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {documents.length ? documents.map((document) => (
              <tr className={selectedIds.has(document.id) ? 'selected-row' : ''} key={document.id}>
                <td>
                  <strong>{document.title || document.filename}</strong>
                  <small>{fileType(document)} · {formatBytes(document.size_bytes)} · {document.pages ?? 1}p</small>
                </td>
                <td>
                  <small className="mono-sm">{document.cipher ?? 'Local'}</small>
                  <small className="mono-sm">{shortHash(document.sha256)}</small>
                </td>
                <td>
                  {(document.sensitive_count ?? 0) > 0
                    ? <Tag tone="amber">{document.sensitive_count} FOUND</Tag>
                    : <Tag tone="green">CLEAN</Tag>}
                </td>
                <td>
                  {(document.high_risk_count ?? 0) > 0
                    ? <Tag tone="red">{document.high_risk_count} HIGH</Tag>
                    : <Tag tone="neutral">{document.finding_count ?? 0} TOTAL</Tag>}
                </td>
                <td>{document.chunks || 1}</td>
                <td>{formatDate(document.created_at)}</td>
                <td>
                  <div className="row-actions-group">
                    <button className="row-action" type="button" onClick={() => onInspectDocument(document.id)}>
                      <Eye size={13} />
                      Inspect
                    </button>
                    <button className="row-action" type="button" onClick={() => onSelectDocument(document.id)}>
                      {selectedIds.has(document.id) ? <Check size={13} /> : <Plus size={13} />}
                      {selectedIds.has(document.id) ? 'Active' : 'Use'}
                    </button>
                    <button
                      aria-label={`Delete ${document.title}`}
                      className="row-action danger"
                      type="button"
                      onClick={() => onDeleteDocument(document.id)}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </td>
              </tr>
            )) : (
              <tr><td colSpan={7}>Upload a PDF, TXT, MD or CSV file to populate your local vault.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function AuditView({
  audit,
  isDemoMode,
  verification,
  verifying,
  onExportCsv,
  onExportJson,
  onSimulateTamper,
  onVerify,
}: {
  audit: AuditEvent[];
  isDemoMode: boolean;
  verification: AuditVerification | null;
  verifying: boolean;
  onExportCsv: () => void;
  onExportJson: () => void;
  onSimulateTamper: () => void;
  onVerify: () => void;
}) {
  return (
    <section className="secondary-view">
      <div className="page-intro">
        <div>
          <span className="section-label">GOVERNANCE &amp; CRYPTOGRAPHIC PROOF</span>
          <h2>Tamper-evident audit ledger</h2>
          <p>Every vault access, query, and redaction is chained via SHA-256 from genesis. Export runs with Bearer auth or verifies live in-browser.</p>
        </div>
        <div className="action-bar">
          <button className="primary-action" disabled={verifying || !audit.length} type="button" onClick={onVerify}>
            <ShieldCheck size={15} />
            {verifying ? 'Verifying...' : 'Verify chain'}
          </button>
          {isDemoMode && (
            <button className="outline-action" disabled={!audit.length} type="button" onClick={onSimulateTamper}>
              <ShieldAlert size={15} />
              Test tamper
            </button>
          )}
          <button className="outline-action" disabled={!audit.length} type="button" onClick={onExportCsv}>
            <Download size={15} />
            CSV
          </button>
          <button className="outline-action" disabled={!audit.length} type="button" onClick={onExportJson}>
            <FileJson size={15} />
            JSON
          </button>
        </div>
      </div>

      {verification && (
        <div className={`verify-banner ${verification.valid ? 'valid' : 'invalid'}`} role="status">
          {verification.valid ? <ShieldCheck size={18} /> : <AlertTriangle size={18} />}
          <div>
            <strong>{verification.valid ? 'Cryptographic chain verified' : `Tampering detected at event #${verification.broken_at_id}`}</strong>
            <p>{verification.reason} · Head: <code>{shortHash(verification.chain_head)}</code></p>
          </div>
        </div>
      )}

      <div className="table-card">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Time</th>
              <th>Action</th>
              <th>Resource</th>
              <th>Result</th>
              <th>Prev → Hash</th>
            </tr>
          </thead>
          <tbody>
            {audit.length ? audit.map((event, index) => {
              const broken = verification && !verification.valid && verification.broken_at_id === event.id;
              return (
                <tr className={broken ? 'tampered-row' : ''} key={event.id ?? `${event.timestamp}-${index}`}>
                  <td><span className="mono-sm">{event.id ?? audit.length - index}</span></td>
                  <td>{formatDate(event.timestamp)}</td>
                  <td>{formatAction(event.action)}</td>
                  <td>{event.resource || 'Local knowledge vault'}</td>
                  <td>
                    <Tag tone={['ALLOWED', 'SUCCESS', 'SEEDED', 'STAGED'].includes(event.result) ? 'green' : event.result === 'ALTERED' ? 'red' : 'neutral'}>
                      {event.result || 'RECORDED'}
                    </Tag>
                  </td>
                  <td>
                    <small className="mono-sm">{shortHash(event.prev_hash)} → {shortHash(event.hash)}</small>
                  </td>
                </tr>
              );
            }) : (
              <tr><td colSpan={6}>No audit events have been recorded yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function ModelsView({
  health,
  selectedModelId,
  onSelectModel,
}: {
  health: HealthStatus | null;
  selectedModelId: ModelId;
  onSelectModel: (modelId: ModelId) => void;
}) {
  const installed = new Set((health?.installed_models ?? []).map((m) => m.toLowerCase()));

  return (
    <section className="secondary-view">
      <div className="page-intro">
        <div>
          <span className="section-label">OPEN-WEIGHT MODELS</span>
          <h2>Model registry</h2>
          <p>Hot-swappable local Ollama model lanes with automatic fallback to deterministic BM25 retrieval when offline.</p>
        </div>
      </div>
      <div className="model-grid">
        {MODEL_CATALOG.map((model) => {
          const active = model.id === selectedModelId;
          const Icon = MODEL_ICONS[model.lane];
          const isPulled = installed.has(model.id.toLowerCase());
          const status = active ? 'ACTIVE' : isPulled ? 'OLLAMA READY' : 'BM25 FALLBACK';

          return (
            <button
              aria-pressed={active}
              className={`model-card ${active ? 'active-model-card' : ''}`}
              key={model.id}
              type="button"
              onClick={() => onSelectModel(model.id)}
            >
              <div>
                <span className="model-logo"><Icon size={20} /></span>
                <Tag tone={active ? 'green' : isPulled ? 'amber' : 'neutral'}>{status}</Tag>
              </div>
              <h3>{model.title}</h3>
              <p>{model.copy}</p>
              <footer>
                <span>{model.size}</span>
                <strong>{model.lane}</strong>
                <span className="model-action">{active ? 'Selected' : 'Use model'}</span>
              </footer>
            </button>
          );
        })}
      </div>
    </section>
  );
}
