import { useEffect, useRef, useState, type ChangeEvent } from 'react';
import { getCurrentUser, logoutAccount, sessionStore } from './api/aegis';
import { AuthGate } from './components/AuthGate';
import { CommandPalette } from './components/CommandPalette';
import { AuditView, DocumentsView, ModelsView } from './components/DataViews';
import { DocumentModal } from './components/DocumentModal';
import { ErrorBoundary } from './components/ErrorBoundary';
import { EvidenceDrawer } from './components/EvidenceDrawer';
import { Toast } from './components/Primitives';
import { RiskRegisterView } from './components/RiskRegisterView';
import { Sidebar } from './components/Sidebar';
import { Topbar } from './components/Topbar';
import { WorkspaceView } from './components/WorkspaceView';
import { useAegisWorkspace } from './hooks/useAegisWorkspace';
import { ACCEPTED_UPLOADS, DEMO_USER } from './lib/constants';
import type { AuthUser, RiskFinding } from './types';

function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingSession, setCheckingSession] = useState(() => Boolean(sessionStore.get()));
  const isDemoMode = user?.id === DEMO_USER.id;
  const workspace = useAegisWorkspace(Boolean(user), isDemoMode);
  const uploadInputRef = useRef<HTMLInputElement | null>(null);

  const openUploadPicker = () => uploadInputRef.current?.click();
  const handleHiddenUpload = (event: ChangeEvent<HTMLInputElement>) => {
    void workspace.handleUpload(event.target.files?.[0]);
    event.target.value = '';
  };

  useEffect(() => {
    if (!sessionStore.get()) return;
    void getCurrentUser()
      .then(setUser)
      .catch(() => sessionStore.clear())
      .finally(() => setCheckingSession(false));
  }, []);

  async function logout() {
    if (!isDemoMode) {
      try { await logoutAccount(); } catch { /* A local lock must always succeed. */ }
      sessionStore.clear();
    }
    workspace.clearWorkspace();
    setUser(null);
  }

  function investigateFinding(finding: RiskFinding) {
    if (finding.document_id) {
      workspace.toggleDocument(finding.document_id, false);
    }
    workspace.setView('workspace');
    void workspace.submitQuestion(`Explain ${finding.id} (${finding.raw_severity}) from ${finding.document} and list remediation steps.`);
  }

  if (checkingSession) {
    return (
      <div className="auth-shell">
        <div className="auth-loader"><span className="pulse" /> Verifying local session...</div>
      </div>
    );
  }
  if (!user) return <AuthGate onAuthenticated={setUser} />;

  return (
    <ErrorBoundary>
      <input
        ref={uploadInputRef}
        aria-hidden="true"
        className="visually-hidden-input"
        tabIndex={-1}
        type="file"
        accept={ACCEPTED_UPLOADS}
        onChange={handleHiddenUpload}
      />
      <div className="app-shell">
        <Sidebar
          activeView={workspace.activeView}
          health={workspace.health}
          highRiskCount={workspace.riskRegister.summary.high}
          isDemoMode={isDemoMode || workspace.offlineDemo}
          isOpen={workspace.mobileOpen}
          user={user}
          onCloseMobile={() => workspace.mobileOpen && workspace.toggleMobileMenu()}
          onLogout={logout}
          onNavigate={workspace.setView}
        />
        <main>
          <Topbar
            activeView={workspace.activeView}
            health={workspace.health}
            isDemoMode={isDemoMode || workspace.offlineDemo}
            theme={workspace.theme}
            onOpenPalette={() => workspace.setPaletteOpen(true)}
            onReset={workspace.resetConversation}
            onToggleMenu={workspace.toggleMobileMenu}
            onToggleTheme={workspace.toggleTheme}
          />
          {workspace.activeView === 'workspace' && (
            <WorkspaceView
              auditCount={workspace.auditCount}
              busy={workspace.busy}
              chunkTotal={workspace.chunkTotal}
              documentSearch={workspace.documentSearch}
              documents={workspace.documents}
              dragActive={workspace.dragActive}
              health={workspace.health}
              lastEgressBytes={workspace.lastEgressBytes}
              messages={workspace.messages}
              prompt={workspace.prompt}
              redactPii={workspace.redactPii}
              selectedDocuments={workspace.selectedDocuments}
              selectedIds={workspace.selectedIds}
              selectedModel={workspace.selectedModel}
              sensitiveTotal={workspace.sensitiveTotal}
              trace={workspace.trace}
              uploading={workspace.uploading}
              user={user}
              onCopy={workspace.showToast}
              onDocumentSearch={workspace.setDocumentSearch}
              onDragActive={workspace.setDragActive}
              onInspectCitation={workspace.setActiveCitation}
              onInspectDocument={(id) => void workspace.inspectDocument(id)}
              onPromptChange={workspace.setPrompt}
              onSelectAllDocuments={workspace.selectAllDocuments}
              onSelectDocument={workspace.toggleDocument}
              onSubmit={workspace.submitQuestion}
              onToggleRedactPii={workspace.toggleRedactPii}
              onUpload={workspace.handleUpload}
            />
          )}
          {workspace.activeView === 'risks' && (
            <RiskRegisterView
              register={workspace.riskRegister}
              onInspectDocument={(id) => void workspace.inspectDocument(id)}
              onInvestigate={investigateFinding}
            />
          )}
          {workspace.activeView === 'documents' && (
            <DocumentsView
              documents={workspace.documents}
              selectedIds={workspace.selectedIds}
              onDeleteDocument={(id) => void workspace.removeDocument(id)}
              onInspectDocument={(id) => void workspace.inspectDocument(id)}
              onSelectDocument={(documentId) => {
                workspace.toggleDocument(documentId, false);
                workspace.setView('workspace');
              }}
              onUploadClick={openUploadPicker}
            />
          )}
          {workspace.activeView === 'audit' && (
            <AuditView
              audit={workspace.audit}
              isDemoMode={isDemoMode || workspace.offlineDemo}
              verification={workspace.auditVerification}
              verifying={workspace.verifying}
              onExportCsv={() => void workspace.exportAuditCsv()}
              onExportJson={workspace.exportAuditJson}
              onSimulateTamper={workspace.simulateDemoTamper}
              onVerify={() => void workspace.verifyChain()}
            />
          )}
          {workspace.activeView === 'models' && (
            <ModelsView
              health={workspace.health}
              selectedModelId={workspace.selectedModelId}
              onSelectModel={workspace.selectModel}
            />
          )}
        </main>
      </div>

      <EvidenceDrawer
        citation={workspace.activeCitation}
        onClose={() => workspace.setActiveCitation(null)}
        onOpenDocument={(id) => void workspace.inspectDocument(id)}
      />
      <DocumentModal
        detail={workspace.activeDocDetail}
        onClose={() => workspace.setActiveDocDetail(null)}
        onDelete={(id) => void workspace.removeDocument(id)}
      />
      <CommandPalette
        documents={workspace.documents}
        open={workspace.paletteOpen}
        redactPii={workspace.redactPii}
        theme={workspace.theme}
        onAsk={(q) => void workspace.submitQuestion(q)}
        onClose={() => workspace.setPaletteOpen(false)}
        onInspectDocument={(id) => void workspace.inspectDocument(id)}
        onNavigate={workspace.setView}
        onSelectModel={workspace.selectModel}
        onToggleRedact={workspace.toggleRedactPii}
        onToggleTheme={workspace.toggleTheme}
        onVerifyAudit={() => void workspace.verifyChain()}
      />
      <Toast message={workspace.toast} />
    </ErrorBoundary>
  );
}

export default App;
