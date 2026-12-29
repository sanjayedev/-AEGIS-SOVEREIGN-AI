import { useState } from 'react';
import { Eye, EyeOff, Lock, ShieldCheck, Trash2, X } from 'lucide-react';
import { formatBytes, formatDate, shortHash } from '../lib/format';
import type { DocumentDetail } from '../types';
import { Tag } from './Primitives';

export function DocumentModal({
  detail,
  onClose,
  onDelete,
}: {
  detail: DocumentDetail | null;
  onClose: () => void;
  onDelete: (documentId: string) => void;
}) {
  const [showRedacted, setShowRedacted] = useState(true);

  if (!detail) return null;

  const dlpEntries = Object.entries(detail.sensitive_breakdown ?? {});

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <div
        aria-label={detail.title}
        aria-modal="true"
        className="doc-modal"
        role="dialog"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-head">
          <div>
            <span className="section-label">DOCUMENT INSPECTOR</span>
            <h3>{detail.title}</h3>
            <small>{detail.filename} · {formatBytes(detail.size_bytes)} · {detail.pages ?? 1} page{(detail.pages ?? 1) === 1 ? '' : 's'} · {formatDate(detail.created_at)}</small>
          </div>
          <button aria-label="Close document preview" className="icon-button" type="button" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div className="doc-meta-strip">
          <div>
            <small>CIPHER</small>
            <strong><Lock size={12} /> {detail.cipher ?? 'Local'}</strong>
          </div>
          <div>
            <small>BLOB INTEGRITY</small>
            <strong>
              <ShieldCheck size={12} />{' '}
              {detail.blob_verified === true ? 'Authenticated' : detail.blob_verified === false ? 'Mismatch!' : 'Session only'}
            </strong>
          </div>
          <div>
            <small>SHA-256</small>
            <strong>{shortHash(detail.sha256)}</strong>
          </div>
          <div>
            <small>DLP ENTITIES</small>
            <strong>{detail.sensitive_count ?? 0} detected</strong>
          </div>
        </div>

        <div className="doc-toolbar">
          <div className="dlp-tags">
            {dlpEntries.length ? dlpEntries.map(([kind, count]) => (
              <Tag key={kind} tone="red">{kind}: {count}</Tag>
            )) : <Tag tone="green">NO PII PATTERNS DETECTED</Tag>}
          </div>
          <button
            className="outline-action"
            type="button"
            onClick={() => setShowRedacted((prev) => !prev)}
          >
            {showRedacted ? <Eye size={14} /> : <EyeOff size={14} />}
            {showRedacted ? 'Show raw text' : 'Show redacted'}
          </button>
        </div>

        <pre className="doc-preview-text">
          {showRedacted ? detail.redacted_content : detail.content}
        </pre>

        <div className="drawer-foot">
          <button
            className="danger-action"
            type="button"
            onClick={() => onDelete(detail.id)}
          >
            <Trash2 size={14} />
            Delete from vault
          </button>
          <button className="outline-action" type="button" onClick={onClose}>Close</button>
        </div>
      </div>
    </div>
  );
}
