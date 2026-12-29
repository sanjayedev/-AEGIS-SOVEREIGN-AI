import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Boxes,
  Database,
  FileCheck2,
  FileText,
  LayoutDashboard,
  Moon,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { MODEL_CATALOG, SUGGESTED_QUESTIONS } from '../lib/constants';
import type { ModelId, ThemeMode, VaultDocument, ViewKey } from '../types';

interface PaletteItem {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: LucideIcon;
  run: () => void;
}

export function CommandPalette({
  documents,
  open,
  redactPii,
  theme,
  onAsk,
  onClose,
  onInspectDocument,
  onNavigate,
  onSelectModel,
  onToggleRedact,
  onToggleTheme,
  onVerifyAudit,
}: {
  documents: VaultDocument[];
  open: boolean;
  redactPii: boolean;
  theme: ThemeMode;
  onAsk: (q: string) => void;
  onClose: () => void;
  onInspectDocument: (id: string) => void;
  onNavigate: (view: ViewKey) => void;
  onSelectModel: (id: ModelId) => void;
  onToggleRedact: () => void;
  onToggleTheme: () => void;
  onVerifyAudit: () => void;
}) {
  const [query, setQuery] = useState('');
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      window.setTimeout(() => {
        setQuery('');
        inputRef.current?.focus();
      }, 0);
    }
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const base: PaletteItem[] = [
      { id: 'nav-ws', group: 'Navigate', label: 'Open Workbench', icon: LayoutDashboard, run: () => onNavigate('workspace') },
      { id: 'nav-risks', group: 'Navigate', label: 'Open Risk Register', icon: ShieldAlert, run: () => onNavigate('risks') },
      { id: 'nav-docs', group: 'Navigate', label: 'Open Knowledge Vault', icon: Database, run: () => onNavigate('documents') },
      { id: 'nav-audit', group: 'Navigate', label: 'Open Audit Trail', icon: FileCheck2, run: () => onNavigate('audit') },
      { id: 'nav-models', group: 'Navigate', label: 'Open Model Registry', icon: Boxes, run: () => onNavigate('models') },
      {
        id: 'act-verify',
        group: 'Security',
        label: 'Verify SHA-256 audit chain integrity',
        hint: 'Check tamper proof',
        icon: ShieldCheck,
        run: () => {
          onNavigate('audit');
          onVerifyAudit();
        },
      },
      {
        id: 'act-dlp',
        group: 'Security',
        label: redactPii ? 'Bypass DLP entity masking' : 'Enable DLP entity masking',
        hint: redactPii ? 'Currently ON' : 'Currently OFF',
        icon: ShieldAlert,
        run: onToggleRedact,
      },
      {
        id: 'act-theme',
        group: 'Preferences',
        label: theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme',
        icon: theme === 'dark' ? Sun : Moon,
        run: onToggleTheme,
      },
    ];

    const docItems: PaletteItem[] = documents.map((doc) => ({
      id: `doc-${doc.id}`,
      group: 'Documents',
      label: doc.title,
      hint: `${doc.type ?? 'TXT'} · ${doc.finding_count ?? 0} findings`,
      icon: FileText,
      run: () => onInspectDocument(doc.id),
    }));

    const modelItems: PaletteItem[] = MODEL_CATALOG.map((model) => ({
      id: `model-${model.id}`,
      group: 'Models',
      label: `Use ${model.title}`,
      hint: model.lane,
      icon: Boxes,
      run: () => onSelectModel(model.id),
    }));

    const promptItems: PaletteItem[] = SUGGESTED_QUESTIONS.map((q, idx) => ({
      id: `q-${idx}`,
      group: 'Quick Prompts',
      label: q,
      icon: Sparkles,
      run: () => {
        onNavigate('workspace');
        onAsk(q);
      },
    }));

    return [...base, ...docItems, ...promptItems, ...modelItems];
  }, [documents, onAsk, onInspectDocument, onNavigate, onSelectModel, onToggleRedact, onToggleTheme, onVerifyAudit, redactPii, theme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => `${item.group} ${item.label} ${item.hint ?? ''}`.toLowerCase().includes(q));
  }, [items, query]);

  if (!open) return null;

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <div
        aria-label="Command palette"
        aria-modal="true"
        className="palette-dialog"
        role="dialog"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="palette-search">
          <Search size={16} />
          <input
            ref={inputRef}
            placeholder="Jump to view, document, security action, or prompt..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <kbd>ESC</kbd>
        </div>
        <div className="palette-list">
          {filtered.length ? filtered.map((item) => {
            const Icon = item.icon;
            return (
              <button
                className="palette-item"
                key={item.id}
                type="button"
                onClick={() => {
                  item.run();
                  onClose();
                }}
              >
                <Icon size={15} />
                <span className="palette-label">{item.label}</span>
                <span className="palette-meta">{item.hint ?? item.group}</span>
              </button>
            );
          }) : (
            <p className="palette-empty">No commands match “{query}”.</p>
          )}
        </div>
      </div>
    </div>
  );
}
