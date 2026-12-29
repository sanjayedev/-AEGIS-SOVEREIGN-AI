import { Menu, Moon, RotateCcw, Search, Server, Sun } from 'lucide-react';
import { VIEW_LABELS } from '../lib/constants';
import type { HealthStatus, ThemeMode, ViewKey } from '../types';

export function Topbar({
  activeView,
  health,
  isDemoMode,
  theme,
  onOpenPalette,
  onReset,
  onToggleMenu,
  onToggleTheme,
}: {
  activeView: ViewKey;
  health: HealthStatus | null;
  isDemoMode: boolean;
  theme: ThemeMode;
  onOpenPalette: () => void;
  onReset: () => void;
  onToggleMenu: () => void;
  onToggleTheme: () => void;
}) {
  const title = VIEW_LABELS[activeView] ?? 'Workbench';
  const healthLabel = isDemoMode
    ? 'BROWSER BM25'
    : health
      ? health.ollama
        ? 'OLLAMA LIVE'
        : 'LOCAL BM25'
      : 'OFFLINE DEMO';
  const chipTone = health && health.chain_valid === false
    ? 'offline'
    : isDemoMode
      ? 'demo'
      : health
        ? 'online'
        : 'offline';

  return (
    <header className="topbar">
      <button className="mobile-menu" type="button" aria-label="Toggle navigation" onClick={onToggleMenu}>
        <Menu size={19} />
      </button>
      <div>
        <p className="eyebrow">ZERO-EGRESS INTELLIGENCE WORKBENCH</p>
        <h1>{title === 'Workbench' ? 'Agent workbench' : title}</h1>
      </div>
      <div className="top-actions">
        <button className="palette-trigger" type="button" onClick={onOpenPalette}>
          <Search size={13} />
          <span>Command</span>
          <kbd>⌘K</kbd>
        </button>
        <div className={`health-chip ${chipTone}`}>
          <Server size={13} />
          <span>{healthLabel}</span>
        </div>
        <div className="classification">
          <span />
          CONFIDENTIAL
        </div>
        <button
          className="icon-button"
          type="button"
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
          onClick={onToggleTheme}
        >
          {theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
        </button>
        <button className="icon-button" type="button" title="Clear active conversation" aria-label="Clear active conversation" onClick={onReset}>
          <RotateCcw size={16} />
        </button>
      </div>
    </header>
  );
}
