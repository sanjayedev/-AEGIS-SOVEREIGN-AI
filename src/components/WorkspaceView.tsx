import type {
  AuthUser,
  ChatMessage,
  Citation,
  HealthStatus,
  ModelOption,
  TraceStep,
  VaultDocument,
} from '../types';
import { ConversationPanel } from './ConversationPanel';
import { TracePanel } from './TracePanel';
import { VaultPanel } from './VaultPanel';

export function WorkspaceView(props: {
  auditCount: number;
  busy: boolean;
  chunkTotal: number;
  documentSearch: string;
  documents: VaultDocument[];
  dragActive: boolean;
  health: HealthStatus | null;
  lastEgressBytes: number;
  messages: ChatMessage[];
  prompt: string;
  redactPii: boolean;
  selectedDocuments: VaultDocument[];
  selectedIds: Set<string>;
  selectedModel: ModelOption;
  sensitiveTotal: number;
  trace: TraceStep[];
  uploading: boolean;
  user: AuthUser;
  onCopy: (message: string) => void;
  onDocumentSearch: (value: string) => void;
  onDragActive: (active: boolean) => void;
  onInspectCitation: (citation: Citation) => void;
  onInspectDocument: (documentId: string) => void;
  onPromptChange: (value: string) => void;
  onSelectAllDocuments: () => void;
  onSelectDocument: (documentId: string, additive: boolean) => void;
  onSubmit: (question?: string) => Promise<void>;
  onToggleRedactPii: () => void;
  onUpload: (file?: File) => Promise<void>;
}) {
  return (
    <section className="view active">
      <div className="workspace-grid">
        <VaultPanel
          auditCount={props.auditCount}
          chunkTotal={props.chunkTotal}
          documentSearch={props.documentSearch}
          documents={props.documents}
          dragActive={props.dragActive}
          health={props.health}
          selectedDocuments={props.selectedDocuments}
          selectedIds={props.selectedIds}
          sensitiveTotal={props.sensitiveTotal}
          uploading={props.uploading}
          onDocumentSearch={props.onDocumentSearch}
          onDragActive={props.onDragActive}
          onInspectDocument={props.onInspectDocument}
          onSelectAllDocuments={props.onSelectAllDocuments}
          onSelectDocument={props.onSelectDocument}
          onUpload={props.onUpload}
        />
        <ConversationPanel
          busy={props.busy}
          health={props.health}
          messages={props.messages}
          prompt={props.prompt}
          redactPii={props.redactPii}
          selectedDocuments={props.selectedDocuments}
          selectedModel={props.selectedModel}
          user={props.user}
          onCopy={props.onCopy}
          onInspectCitation={props.onInspectCitation}
          onPromptChange={props.onPromptChange}
          onSubmit={props.onSubmit}
          onToggleRedactPii={props.onToggleRedactPii}
        />
        <TracePanel
          egressBytes={props.lastEgressBytes}
          health={props.health}
          lastRoute={props.trace[1]?.title || 'Awaiting request'}
          trace={props.trace}
        />
      </div>
    </section>
  );
}
