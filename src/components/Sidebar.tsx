import { Boxes, Database, FileCheck2, LayoutDashboard, LogOut, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { VIEW_LABELS } from '../lib/constants';
import { userInitials } from '../lib/format';
import type { AuthUser, HealthStatus, ViewKey } from '../types';

const NAV_ITEMS: Array<{ key: ViewKey; label: string; icon: LucideIcon }> = [
  { key: 'workspace', label: VIEW_LABELS.workspace, icon: LayoutDashboard },
  { key: 'risks', label: VIEW_LABELS.risks, icon: ShieldAlert },
  { key: 'documents', label: VIEW_LABELS.documents, icon: Database },
  { key: 'audit', label: VIEW_LABELS.audit, icon: FileCheck2 },
  { key: 'models', label: VIEW_LABELS.models, icon: Boxes },
];

export function Sidebar({
  activeView,
  health,
  highRiskCount,
  isDemoMode,
  isOpen,
  onCloseMobile,
  onLogout,
  onNavigate,
  user,
}: {
  activeView: ViewKey;
  health: HealthStatus | null;
  highRiskCount: number;
  isDemoMode: boolean;
  isOpen: boolean;
  onCloseMobile: () => void;
  onLogout: () => void;
  onNavigate: (view: ViewKey) => void;
  user: AuthUser;
}) {
  const chainHealthy = health?.chain_valid !== false;

  return (
    <>
      {isOpen && <div className="sidebar-backdrop" role="presentation" onClick={onCloseMobile} />}
      <aside className={`sidebar ${isOpen ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <ShieldCheck size={18} strokeWidth={2.4} />
          </div>
          <div>
            <strong>AEGIS</strong>
            <small>SOVEREIGN AI</small>
          </div>
        </div>

        <nav aria-label="Main navigation">
          {NAV_ITEMS.map(({ key, label, icon: Icon }) => (
            <button
              key={key}
              aria-current={activeView === key ? 'page' : undefined}
              className={`nav-item ${activeView === key ? 'active' : ''}`}
              type="button"
              onClick={() => onNavigate(key)}
            >
              <Icon size={18} />
              <span>{label}</span>
              {key === 'risks' && highRiskCount > 0 && (
                <span className="nav-badge">{highRiskCount}</span>
              )}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="security-card">
            <div className={`status-line ${chainHealthy ? '' : 'tampered'}`}>
              <span className={`pulse ${chainHealthy ? '' : 'danger'}`} />
              <b>{chainHealthy ? (isDemoMode ? 'BROWSER SANDBOX' : 'AIR-GAPPED') : 'CHAIN ALERT'}</b>
            </div>
            <p>
              {isDemoMode
                ? 'Running entirely inside your browser with zero external requests.'
                : 'All inference, indexing, and audit signing remain inside this device.'}
            </p>
            <div className="security-meta">
              <span>Vault cipher</span>
              <strong>{health?.encryption_cipher ?? 'Local'}</strong>
            </div>
            <div className="security-meta">
              <span>Network egress</span>
              <strong>0 bytes</strong>
            </div>
          </div>
          <div className="operator">
            <div className="avatar">{userInitials(user.name)}</div>
            <div>
              <strong>{user.name}</strong>
              <small>@{user.username}</small>
            </div>
            <button className="operator-logout" type="button" title="Lock vault" aria-label="Lock vault" onClick={onLogout}>
              <LogOut size={16} />
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
