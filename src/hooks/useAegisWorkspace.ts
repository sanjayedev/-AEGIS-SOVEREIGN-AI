import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AegisApiError,
  askQuestion,
  deleteDocument,
  downloadAuditCsv,
  getAudit,
  getDocumentDetail,
  getDocuments,
  getHealth,
  getRiskRegister,
  uploadDocument,
  verifyAuditChain,
} from '../api/aegis';
import { AUDIT_GENESIS, computeAuditLink, hashString, verifyClientAuditChain } from '../lib/auditChain';
import { DEFAULT_MODEL_ID, DEMO_CORPUS, modelById } from '../lib/constants';
import {
  buildDemoDocumentDetail,
  buildDemoRiskRegister,
  decorateDemoDoc,
  runBrowserBm25Chat,
  type DemoStoredDoc,
} from '../lib/demoEngine';
import { auditEventsToCsv, displayTitle } from '../lib/format';
import { completeTrace, initialTrace, runningTrace } from '../lib/trace';
import { validateUploadFile } from '../lib/validation';
import type {
  AuditEvent,
  AuditVerification,
  ChatMessage,
  ChatResponse,
  Citation,
  DocumentDetail,
  HealthStatus,
  ModelId,
  RiskRegister,
  ThemeMode,
  TraceStep,
  VaultDocument,
  ViewKey,
} from '../types';

const THEME_KEY = 'aegis_theme_mode';

function uid(prefix: string): string {
  const random = globalThis.crypto?.randomUUID?.();
  return `${prefix}-${random ?? `${Date.now()}-${Math.round(Math.random() * 1000)}`}`;
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function readInitialTheme(): ThemeMode {
  const stored = localStorage.getItem(THEME_KEY);
  if (stored === 'dark' || stored === 'light') return stored;
  return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

export function normalizeSelection(current: Set<string>, documents: VaultDocument[]): Set<string> {
  const validIds = new Set(documents.map((document) => document.id));
  const next = new Set([...current].filter((id) => validIds.has(id)));
  const first = documents[0];
  if (!next.size && first) next.add(first.id);
  return next;
}

export function useAegisWorkspace(enabled = true, isDemoMode = false) {
  const [activeView, setActiveView] = useState<ViewKey>('workspace');
  const [activeCitation, setActiveCitation] = useState<Citation | null>(null);
  const [activeDocDetail, setActiveDocDetail] = useState<DocumentDetail | null>(null);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [auditVerification, setAuditVerification] = useState<AuditVerification | null>(null);
  const [busy, setBusy] = useState(false);
  const [demoStore, setDemoStore] = useState<DemoStoredDoc[]>(DEMO_CORPUS);
  const [documentSearch, setDocumentSearch] = useState('');
  const [documents, setDocuments] = useState<VaultDocument[]>([]);
  const [dragActive, setDragActive] = useState(false);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [lastEgressBytes, setLastEgressBytes] = useState(0);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [offlineDemo, setOfflineDemo] = useState(isDemoMode);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [prompt, setPrompt] = useState('');
  const [redactPii, setRedactPii] = useState(true);
  const [riskRegister, setRiskRegister] = useState<RiskRegister>({
    findings: [],
    summary: { total: 0, high: 0, medium: 0, low: 0, documents_scanned: 0 },
  });
  const [selectedModelId, setSelectedModelId] = useState<ModelId>(DEFAULT_MODEL_ID);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [toast, setToast] = useState<string | null>(null);
  const [trace, setTrace] = useState<TraceStep[]>(() => initialTrace(true));
  const [uploading, setUploading] = useState(false);
  const [verifying, setVerifying] = useState(false);

  const toastTimer = useRef<number | null>(null);
  const demoAuditSeq = useRef(1);
  const demoAuditRef = useRef<AuditEvent[]>([]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  useEffect(() => {
    setOfflineDemo(isDemoMode);
  }, [isDemoMode]);

  const showToast = useCallback((message: string) => {
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    setToast(message);
    toastTimer.current = window.setTimeout(() => setToast(null), 3000);
  }, []);

  const appendDemoAudit = useCallback(async (action: string, resource: string, result: string): Promise<string> => {
    const existing = demoAuditRef.current;
    const prevHash = existing[0]?.hash ?? AUDIT_GENESIS;
    const timestamp = new Date().toISOString();
    const id = demoAuditSeq.current++;
    const hash = await computeAuditLink(prevHash, timestamp, action, resource, result);
    const event: AuditEvent = { id, timestamp, action, resource, result, prev_hash: prevHash, hash };
    const next = [event, ...existing];
    demoAuditRef.current = next;
    setAudit(next);
    setHealth((current) => current ? { ...current, chain_head: hash, audit_events: next.length } : current);
    return hash;
  }, []);

  const selectedDocuments = useMemo(() => {
    if (!selectedIds.size) return documents;
    const selected = documents.filter((document) => selectedIds.has(document.id));
    return selected.length ? selected : documents;
  }, [documents, selectedIds]);

  const sourceIds = useMemo(
    () => selectedDocuments
      .filter((document) => !document.volatile && !document.id.startsWith('demo-'))
      .map((document) => document.id),
    [selectedDocuments],
  );

  const chunkTotal = useMemo(
    () => documents.reduce((total, document) => total + Math.max(document.chunks || 1, 1), 0),
    [documents],
  );

  const sensitiveTotal = useMemo(
    () => documents.reduce((total, document) => total + (document.sensitive_count ?? 0), 0),
    [documents],
  );

  const selectedModel = useMemo(() => modelById(selectedModelId), [selectedModelId]);

  const seedDemoWorkspace = useCallback(async () => {
    demoAuditRef.current = [];
    demoAuditSeq.current = 1;
    const docs = DEMO_CORPUS.map((e) => e.doc);
    setDemoStore(DEMO_CORPUS);
    setDocuments(docs);
    setSelectedIds(new Set(docs.map((d) => d.id)));
    setRiskRegister(buildDemoRiskRegister(DEMO_CORPUS));
    setOfflineDemo(true);
    setAuditVerification(null);

    let head = AUDIT_GENESIS;
    for (const entry of DEMO_CORPUS) {
      head = await appendDemoAudit('DOCUMENT_INDEXED', entry.doc.filename, 'SEEDED');
    }
    setHealth({
      status: 'secure',
      ollama: false,
      network_egress: 'blocked-by-design',
      mode: 'browser-demo',
      encryption_cipher: 'WebCrypto-Local',
      chain_valid: true,
      chain_head: head,
      documents: docs.length,
      audit_events: demoAuditRef.current.length,
    });
  }, [appendDemoAudit]);

  const refreshHealth = useCallback(async () => {
    if (isDemoMode) return;
    try {
      const nextHealth = await getHealth();
      setHealth(nextHealth);
      setOfflineDemo(false);
    } catch {
      setHealth(null);
      setOfflineDemo(true);
    }
  }, [isDemoMode]);

  const refreshAudit = useCallback(async () => {
    if (isDemoMode) return;
    try {
      setAudit(await getAudit());
    } catch {
      setAudit([]);
    }
  }, [isDemoMode]);

  const refreshRisks = useCallback(async () => {
    if (isDemoMode) {
      setRiskRegister(buildDemoRiskRegister(demoStore));
      return;
    }
    try {
      setRiskRegister(await getRiskRegister());
    } catch {
      setRiskRegister(buildDemoRiskRegister(demoStore));
    }
  }, [demoStore, isDemoMode]);

  const refreshDocuments = useCallback(async () => {
    if (isDemoMode) return;
    try {
      const nextDocuments = await getDocuments();
      setDocuments(nextDocuments);
      setOfflineDemo(false);
      setSelectedIds((current) => normalizeSelection(current, nextDocuments));
    } catch {
      await seedDemoWorkspace();
    }
  }, [isDemoMode, seedDemoWorkspace]);

  const refreshAll = useCallback(async () => {
    if (isDemoMode) {
      await seedDemoWorkspace();
      return;
    }
    await Promise.allSettled([refreshHealth(), refreshDocuments(), refreshAudit(), refreshRisks()]);
  }, [isDemoMode, refreshAudit, refreshDocuments, refreshHealth, refreshRisks, seedDemoWorkspace]);

  useEffect(() => {
    if (!enabled) return;
    const initialLoad = window.setTimeout(() => void refreshAll(), 0);
    // Never poll missing /api/health endpoints in static browser demo mode.
    if (isDemoMode) {
      return () => window.clearTimeout(initialLoad);
    }
    const healthPoll = window.setInterval(() => void refreshHealth(), 25000);
    return () => {
      window.clearTimeout(initialLoad);
      window.clearInterval(healthPoll);
    };
  }, [enabled, isDemoMode, refreshAll, refreshHealth]);

  useEffect(() => {
    return () => {
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
    };
  }, []);

  // Global keyboard shortcut for Command Palette (Cmd/Ctrl+K) and Escape.
  useEffect(() => {
    if (!enabled) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      } else if (event.key === 'Escape') {
        setPaletteOpen(false);
        setActiveCitation(null);
        setActiveDocDetail(null);
        setMobileOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [enabled]);

  const clearWorkspace = useCallback(() => {
    setActiveView('workspace');
    setActiveCitation(null);
    setActiveDocDetail(null);
    setAudit([]);
    setAuditVerification(null);
    setBusy(false);
    setDocumentSearch('');
    setDocuments([]);
    setDragActive(false);
    setMessages([]);
    setMobileOpen(false);
    setPaletteOpen(false);
    setPrompt('');
    setSelectedModelId(DEFAULT_MODEL_ID);
    setSelectedIds(new Set());
    setHealth(null);
    setLastEgressBytes(0);
    setTrace(initialTrace(true));
    setUploading(false);
    demoAuditRef.current = [];
    demoAuditSeq.current = 1;
  }, []);

  const setView = useCallback((view: ViewKey) => {
    setActiveView(view);
    setMobileOpen(false);
    setPaletteOpen(false);
    if (view === 'audit' && !isDemoMode && !offlineDemo) void refreshAudit();
    if (view === 'risks' && !isDemoMode && !offlineDemo) void refreshRisks();
  }, [isDemoMode, offlineDemo, refreshAudit, refreshRisks]);

  const toggleMobileMenu = useCallback(() => setMobileOpen((open) => !open), []);
  const toggleTheme = useCallback(() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark')), []);

  const toggleRedactPii = useCallback(() => {
    setRedactPii((prev) => {
      const next = !prev;
      showToast(next ? 'Pre-inference DLP masking enabled' : 'DLP masking bypassed for this session');
      return next;
    });
  }, [showToast]);

  const resetConversation = useCallback(() => {
    setTrace(initialTrace(redactPii));
    setPrompt('');
    setMessages([]);
    setActiveCitation(null);
    setBusy(false);
    setLastEgressBytes(0);
    showToast('Secure session cleared');
  }, [redactPii, showToast]);

  const toggleDocument = useCallback((documentId: string, additive: boolean) => {
    const doc = documents.find((item) => item.id === documentId);
    setSelectedIds((current) => {
      if (!additive) return new Set([documentId]);
      const next = new Set(current);
      if (next.has(documentId)) next.delete(documentId);
      else next.add(documentId);
      return normalizeSelection(next, documents);
    });
    if (doc) showToast(`${doc.title || doc.filename} selected as active context`);
  }, [documents, showToast]);

  const selectAllDocuments = useCallback(() => {
    setSelectedIds(new Set(documents.map((d) => d.id)));
    showToast(`All ${documents.length} sources selected`);
  }, [documents, showToast]);

  const selectModel = useCallback((modelId: ModelId) => {
    const model = modelById(modelId);
    setSelectedModelId(model.id);
    setTrace((current) => current.map((step, index) => (
      index === 1 ? { ...step, title: model.route, detail: `${model.title} selected` } : step
    )));
    showToast(`${model.title} selected`);
  }, [showToast]);

  const inspectDocument = useCallback(async (documentId: string) => {
    if (isDemoMode || offlineDemo || documentId.startsWith('demo-') || documentId.startsWith('session-doc-')) {
      const found = demoStore.find((item) => item.doc.id === documentId);
      if (found) setActiveDocDetail(buildDemoDocumentDetail(found));
      return;
    }
    try {
      const detail = await getDocumentDetail(documentId);
      setActiveDocDetail(detail);
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to load document preview');
    }
  }, [demoStore, isDemoMode, offlineDemo, showToast]);

  const handleUpload = useCallback(async (file?: File) => {
    if (!file) return;
    const validation = validateUploadFile(file);
    if (!validation.ok) {
      showToast(validation.message);
      return;
    }

    setUploading(true);
    try {
      if (isDemoMode || offlineDemo) {
        const text = validation.extension === 'pdf'
          ? 'PDF staged in browser demo vault. Run the local FastAPI backend (`uvicorn backend.main:app`) for full pypdf text extraction and encrypted disk storage.'
          : await file.text();
        const sha = await hashString(text);
        const entry = decorateDemoDoc(
          uid('session-doc'),
          file.name,
          displayTitle(file.name.replace(/\.[^.]+$/, '')),
          text,
          sha,
        );
        const nextStore = [entry, ...demoStore];
        setDemoStore(nextStore);
        setDocuments((current) => [entry.doc, ...current]);
        setSelectedIds(new Set([entry.doc.id]));
        setRiskRegister(buildDemoRiskRegister(nextStore));
        await appendDemoAudit('DOCUMENT_INDEXED', file.name, 'STAGED');
        showToast(`${file.name} indexed in browser vault`);
        return;
      }

      const uploaded = await uploadDocument(file);
      setDocuments((current) => [uploaded, ...current.filter((document) => document.id !== uploaded.id)]);
      setSelectedIds(new Set([uploaded.id]));
      showToast(`${file.name} encrypted & indexed locally`);
      await Promise.allSettled([refreshAudit(), refreshHealth(), refreshRisks()]);
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  }, [appendDemoAudit, demoStore, isDemoMode, offlineDemo, refreshAudit, refreshHealth, refreshRisks, showToast]);

  const removeDocument = useCallback(async (documentId: string) => {
    const target = documents.find((d) => d.id === documentId);
    if (!target) return;

    if (isDemoMode || offlineDemo || documentId.startsWith('demo-') || documentId.startsWith('session-doc-')) {
      const nextStore = demoStore.filter((item) => item.doc.id !== documentId);
      const nextDocs = documents.filter((d) => d.id !== documentId);
      setDemoStore(nextStore);
      setDocuments(nextDocs);
      setSelectedIds((current) => normalizeSelection(current, nextDocs));
      setRiskRegister(buildDemoRiskRegister(nextStore));
      if (activeDocDetail?.id === documentId) setActiveDocDetail(null);
      await appendDemoAudit('DOCUMENT_DELETED', target.filename, 'SUCCESS');
      showToast(`Removed ${target.filename} from demo vault`);
      return;
    }

    try {
      await deleteDocument(documentId);
      const nextDocs = documents.filter((d) => d.id !== documentId);
      setDocuments(nextDocs);
      setSelectedIds((current) => normalizeSelection(current, nextDocs));
      if (activeDocDetail?.id === documentId) setActiveDocDetail(null);
      await Promise.allSettled([refreshAudit(), refreshHealth(), refreshRisks()]);
      showToast(`Deleted ${target.filename} from encrypted vault`);
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Delete failed');
    }
  }, [activeDocDetail?.id, appendDemoAudit, demoStore, documents, isDemoMode, offlineDemo, refreshAudit, refreshHealth, refreshRisks, showToast]);

  const settleMessage = useCallback((messageId: string, result: ChatResponse) => {
    setLastEgressBytes(result.egress_bytes);
    setMessages((current) => current.map((message) => (
      message.id === messageId
        ? {
          ...message,
          content: result.answer,
          citations: result.citations,
          route: result.route,
          model: result.model,
          elapsedMs: result.elapsed_ms,
          egressBytes: result.egress_bytes,
          groundingScore: result.grounding_score,
          redacted: result.redacted,
          timings: result.timings,
          chainHead: result.chain_head,
          mode: result.mode,
          isPending: false,
          isError: false,
        }
        : message
    )));
  }, []);

  const submitQuestion = useCallback(async (question = prompt.trim()) => {
    const trimmedQuestion = question.trim();
    if (!trimmedQuestion || busy) return;

    const userMessage: ChatMessage = { id: uid('msg'), role: 'user', content: trimmedQuestion };
    const pendingId = uid('msg');
    const pendingMessage: ChatMessage = {
      id: pendingId,
      role: 'agent',
      content: 'Scanning local evidence & applying DLP gate...',
      isPending: true,
    };

    setBusy(true);
    setPrompt('');
    setTrace(runningTrace(trimmedQuestion, selectedDocuments.length, redactPii, selectedModel.route));
    setMessages((current) => [...current, userMessage, pendingMessage]);

    const runBrowserFallback = async () => {
      const activeIds = new Set(selectedDocuments.map((d) => d.id));
      const activeEntries = demoStore.filter((entry) => activeIds.has(entry.doc.id));
      const chosen = activeEntries.length ? activeEntries : demoStore;
      const head = await appendDemoAudit('AGENT_QUERY', selectedModel.route, 'ALLOWED');
      const result = runBrowserBm25Chat(trimmedQuestion, chosen, selectedModelId, redactPii, head);
      settleMessage(pendingId, result);
      setTrace(completeTrace({
        route: result.route,
        model: result.model,
        citations: result.citations.length,
        elapsedMs: result.elapsed_ms,
        groundingScore: result.grounding_score,
        redactedCount: result.redacted?.total ?? 0,
        dlpEnabled: redactPii,
        timings: result.timings,
      }));
    };

    try {
      if (isDemoMode || offlineDemo) {
        await runBrowserFallback();
        return;
      }

      const result = await askQuestion(trimmedQuestion, sourceIds, selectedModelId, redactPii);
      settleMessage(pendingId, result);
      setTrace(completeTrace({
        route: result.route,
        model: result.model,
        citations: result.citations.length,
        elapsedMs: result.elapsed_ms,
        groundingScore: result.grounding_score,
        redactedCount: result.redacted?.total ?? 0,
        dlpEnabled: redactPii,
        timings: result.timings,
      }));
      await Promise.allSettled([refreshAudit(), refreshHealth()]);
    } catch (error) {
      if (error instanceof AegisApiError && error.status === 401) {
        setMessages((current) => current.map((item) => (
          item.id === pendingId ? { ...item, content: error.message, isPending: false, isError: true } : item
        )));
        setTrace(initialTrace(redactPii));
        showToast('Session expired — please unlock vault again');
      } else if (error instanceof TypeError) {
        setOfflineDemo(true);
        await runBrowserFallback();
        showToast('Backend unreachable — switched to in-browser BM25 mode');
      } else {
        const message = error instanceof Error ? error.message : 'Unable to complete local analysis.';
        setMessages((current) => current.map((item) => (
          item.id === pendingId ? { ...item, content: message, isPending: false, isError: true } : item
        )));
        setTrace(initialTrace(redactPii));
      }
    } finally {
      setBusy(false);
    }
  }, [
    appendDemoAudit,
    busy,
    demoStore,
    isDemoMode,
    offlineDemo,
    prompt,
    redactPii,
    refreshAudit,
    refreshHealth,
    selectedDocuments,
    selectedModel.route,
    selectedModelId,
    settleMessage,
    showToast,
    sourceIds,
  ]);

  const verifyChain = useCallback(async () => {
    setVerifying(true);
    try {
      const result = isDemoMode || offlineDemo
        ? await verifyClientAuditChain(demoAuditRef.current.length ? demoAuditRef.current : audit)
        : await verifyAuditChain();
      setAuditVerification(result);
      setHealth((current) => current ? { ...current, chain_valid: result.valid, chain_head: result.chain_head } : current);
      showToast(result.valid ? `Audit chain verified (${result.checked} events)` : `Tamper detected at event #${result.broken_at_id}`);
    } catch {
      showToast('Audit verification failed');
    } finally {
      setVerifying(false);
    }
  }, [audit, isDemoMode, offlineDemo, showToast]);

  /** Available in static demo mode so reviewers can watch tamper detection trigger live. */
  const simulateDemoTamper = useCallback(() => {
    if (!(isDemoMode || offlineDemo) || !audit.length) return;
    const tampered = audit.map((event, index) => (
      index === 0 ? { ...event, result: 'ALTERED' } : event
    ));
    demoAuditRef.current = tampered;
    setAudit(tampered);
    setAuditVerification(null);
    showToast('Altered latest audit record — click Verify chain to detect');
  }, [audit, isDemoMode, offlineDemo, showToast]);

  const exportAuditCsv = useCallback(async () => {
    if (!audit.length) {
      showToast('No audit events to export');
      return;
    }
    const stamp = new Date().toISOString().slice(0, 10);
    try {
      const blob = isDemoMode || offlineDemo
        ? new Blob([auditEventsToCsv(audit)], { type: 'text/csv;charset=utf-8' })
        : await downloadAuditCsv();
      triggerDownload(blob, `aegis_audit_${stamp}.csv`);
      showToast('Exported signed audit trail CSV');
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Audit CSV export failed');
    }
  }, [audit, isDemoMode, offlineDemo, showToast]);

  const exportAuditJson = useCallback(() => {
    if (!audit.length) {
      showToast('No audit events to export');
      return;
    }
    const stamp = new Date().toISOString().slice(0, 10);
    const payload = JSON.stringify({
      exported_at: new Date().toISOString(),
      verification: auditVerification,
      events: audit,
    }, null, 2);
    triggerDownload(new Blob([payload], { type: 'application/json' }), `aegis_audit_${stamp}.json`);
    showToast('Exported audit ledger JSON proof');
  }, [audit, auditVerification, showToast]);

  return {
    activeCitation,
    activeDocDetail,
    activeView,
    audit,
    auditCount: audit.length || health?.audit_events || 0,
    auditVerification,
    busy,
    chunkTotal,
    clearWorkspace,
    documentSearch,
    documents,
    dragActive,
    exportAuditCsv,
    exportAuditJson,
    handleUpload,
    health,
    inspectDocument,
    lastEgressBytes,
    messages,
    mobileOpen,
    offlineDemo,
    paletteOpen,
    prompt,
    redactPii,
    removeDocument,
    resetConversation,
    riskRegister,
    selectAllDocuments,
    selectModel,
    selectedDocuments,
    selectedIds,
    selectedModel,
    selectedModelId,
    sensitiveTotal,
    setActiveCitation,
    setActiveDocDetail,
    setDocumentSearch,
    setDragActive,
    setPaletteOpen,
    setPrompt,
    setView,
    showToast,
    simulateDemoTamper,
    submitQuestion,
    theme,
    toast,
    toggleDocument,
    toggleMobileMenu,
    toggleRedactPii,
    toggleTheme,
    trace,
    uploading,
    verifyChain,
    verifying,
  };
}
