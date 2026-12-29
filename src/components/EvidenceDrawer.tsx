import { ExternalLink, FileText, Hash, X } from 'lucide-react';
import type { Citation } from '../types';

function highlightSnippet(text: string, terms: string[]) {
  if (!terms.length) return text;
  const escaped = terms
    .filter((t) => t.length >= 2)
    .map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (!escaped.length) return text;
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  return text.split(regex).map((part, idx) => (
    escaped.some((term) => new RegExp(`^${term}$`, 'i').test(part))
      ? <mark key={`${part}-${idx}`}>{part}</mark>
      : <span key={`${part}-${idx}`}>{part}</span>
  ));
}

export function EvidenceDrawer({
  citation,
  onClose,
  onOpenDocument,
}: {
  citation: Citation | null;
  onClose: () => void;
  onOpenDocument: (documentId: string) => void;
}) {
  if (!citation) return null;

  const coveragePct = citation.coverage !== undefined ? Math.round(citation.coverage * 100) : null;

  return (
    <div className="drawer-backdrop" role="presentation" onClick={onClose}>
      <aside
        aria-label="Evidence inspector"
        aria-modal="true"
        className="evidence-drawer"
        role="dialog"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-head">
          <div>
            <span className="section-label">EVIDENCE INSPECTOR</span>
            <h3>{citation.document}</h3>
            <small>{citation.location}</small>
          </div>
          <button aria-label="Close evidence inspector" className="icon-button" type="button" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div className="evidence-stats">
          <div>
            <small>BM25 SCORE</small>
            <strong>{citation.score !== undefined ? citation.score.toFixed(2) : '—'}</strong>
          </div>
          <div>
            <small>TERM COVERAGE</small>
            <strong>{coveragePct !== null ? `${coveragePct}%` : '—'}</strong>
          </div>
          <div>
            <small>SHA-256</small>
            <strong>{citation.sha256 ? `${citation.sha256.slice(0, 10)}…` : 'local'}</strong>
          </div>
        </div>

        {citation.matched_terms?.length ? (
          <div className="evidence-terms">
            <span className="section-label">MATCHED TERMS</span>
            <div>
              {citation.matched_terms.map((term) => (
                <span className="term-chip" key={term}>{term}</span>
              ))}
            </div>
          </div>
        ) : null}

        <div className="evidence-body">
          <div className="evidence-label-row">
            <FileText size={13} />
            <span>VERBATIM PASSAGE</span>
          </div>
          <pre className="snippet-box">
            {highlightSnippet(citation.snippet || 'No snippet recorded for this citation.', citation.matched_terms ?? [])}
          </pre>
        </div>

        <div className="drawer-foot">
          {citation.sha256 && (
            <span className="hash-inline"><Hash size={12} /> {citation.sha256}</span>
          )}
          {citation.document_id && (
            <button
              className="primary-action"
              type="button"
              onClick={() => {
                onOpenDocument(citation.document_id!);
                onClose();
              }}
            >
              <ExternalLink size={14} />
              Inspect full document
            </button>
          )}
        </div>
      </aside>
    </div>
  );
}
