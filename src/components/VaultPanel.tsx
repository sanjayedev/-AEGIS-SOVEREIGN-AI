import { Check, Eye, FileText, Plus, Search, ShieldAlert, Upload } from 'lucide-react';
import type { ChangeEvent, DragEvent } from 'react';
import { useMemo } from 'react';
import { ACCEPTED_UPLOADS } from '../lib/constants';
import { fileType, formatBytes } from '../lib/format';
import type { HealthStatus, VaultDocument } from '../types';
import { Metric } from './Primitives';

export function VaultPanel({
  auditCount,
  chunkTotal,
  documentSearch,
  documents,
  dragActive,
  health,
  selectedDocuments,
  selectedIds,
  sensitiveTotal,
  uploading,
  onDocumentSearch,
  onDragActive,
  onInspectDocument,
  onSelectAllDocuments,
  onSelectDocument,
  onUpload,
}: {
  auditCount: number;
  chunkTotal: number;
  documentSearch: string;
  documents: VaultDocument[];
  dragActive: boolean;
  health: HealthStatus | null;
  selectedDocuments: VaultDocument[];
  selectedIds: Set<string>;
  sensitiveTotal: number;
  uploading: boolean;
  onDocumentSearch: (value: string) => void;
  onDragActive: (active: boolean) => void;
  onInspectDocument: (documentId: string) => void;
  onSelectAllDocuments: () => void;
  onSelectDocument: (documentId: string, additive: boolean) => void;
  onUpload: (file?: File) => Promise<void>;
}) {
  const visibleDocuments = useMemo(() => {
    const query = documentSearch.trim().toLowerCase();
    if (!query) return documents;
    return documents.filter((document) => (
      `${document.title} ${document.filename}`.toLowerCase().includes(query)
    ));
  }, [documentSearch, documents]);

  const handleDrop = (event: DragEvent<HTMLLabelElement>) => {
    event.preventDefault();
    onDragActive(false);
    void onUpload(event.dataTransfer.files[0]);
  };

  const handleInput = (event: ChangeEvent<HTMLInputElement>) => {
    void onUpload(event.target.files?.[0]);
    event.target.value = '';
  };

  return (
    <section className="vault-panel panel">
      <div className="panel-heading">
        <div>
          <span className="section-label">CONTEXT</span>
          <h2>Secure documents</h2>
        </div>
        <span className="count">{documents.length} {documents.length === 1 ? 'FILE' : 'FILES'}</span>
      </div>

      <label
        className={`dropzone ${dragActive ? 'dragging' : ''} ${uploading ? 'busy' : ''}`}
        onDragEnter={(event) => {
          event.preventDefault();
          onDragActive(true);
        }}
        onDragOver={(event) => event.preventDefault()}
        onDragLeave={(event) => {
          event.preventDefault();
          onDragActive(false);
        }}
        onDrop={handleDrop}
      >
        <input type="file" accept={ACCEPTED_UPLOADS} onChange={handleInput} />
        <span className="upload-icon">
          <Upload size={17} />
        </span>
        <strong>{uploading ? 'Encrypting & indexing...' : 'Drop confidential files'}</strong>
        <small>PDF, TXT, MD or CSV · max 20 MB</small>
      </label>

      <div className="vault-tools">
        <label className="search-field">
          <Search size={14} />
          <input
            aria-label="Filter documents"
            placeholder="Filter vault..."
            type="search"
            value={documentSearch}
            onChange={(event) => onDocumentSearch(event.target.value)}
          />
        </label>
        {documents.length > 1 && (
          <button className="tiny-link" type="button" onClick={onSelectAllDocuments}>
            All ({selectedDocuments.length}/{documents.length})
          </button>
        )}
      </div>

      <div className="doc-list">
        {visibleDocuments.length ? visibleDocuments.map((document) => (
          <DocumentCard
            key={document.id}
            document={document}
            selected={selectedIds.has(document.id)}
            onInspect={() => onInspectDocument(document.id)}
            onSelect={(additive) => onSelectDocument(document.id, additive)}
          />
        )) : (
          <div className="empty-state">No matching documents in the local vault.</div>
        )}
      </div>

      <div className="vault-stats">
        <Metric label="INDEX" value={`${chunkTotal} chunks`} />
        <Metric label="CIPHER" value={(health?.encryption_cipher ?? 'Local').replace('-SHA256-', ' ')} />
        <Metric label="PII / AUDIT" value={`${sensitiveTotal} / ${auditCount}`} />
      </div>
    </section>
  );
}

function DocumentCard({
  document,
  selected,
  onInspect,
  onSelect,
}: {
  document: VaultDocument;
  selected: boolean;
  onInspect: () => void;
  onSelect: (additive: boolean) => void;
}) {
  return (
    <div className={`document ${selected ? 'selected' : ''}`}>
      <button
        aria-pressed={selected}
        className="document-main"
        type="button"
        onClick={(event) => onSelect(event.ctrlKey || event.metaKey || event.shiftKey)}
      >
        <span className="file-icon">{fileType(document)}</span>
        <span className="file-copy">
          <strong>{document.title || document.filename}</strong>
          <small>{fileType(document)} · {formatBytes(document.size_bytes)} · {document.chunks || 1} chunks</small>
          <span className="doc-badges">
            <span className="indexed">
              {selected ? <Check size={11} /> : <FileText size={11} />}
              {document.volatile ? 'Session' : 'Encrypted'}
            </span>
            {(document.sensitive_count ?? 0) > 0 && (
              <span className="dlp-mini">
                <ShieldAlert size={11} />
                {document.sensitive_count} PII
              </span>
            )}
          </span>
        </span>
        <span className="document-state">{selected ? <Check size={14} /> : <Plus size={14} />}</span>
      </button>
      <button
        aria-label={`Inspect ${document.title}`}
        className="doc-preview-btn"
        title="Inspect raw / redacted content"
        type="button"
        onClick={onInspect}
      >
        <Eye size={13} />
      </button>
    </div>
  );
}
