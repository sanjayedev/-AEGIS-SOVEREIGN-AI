import { useMemo, useState } from 'react';
import { ArrowRight, Search, ShieldAlert } from 'lucide-react';
import type { RiskFinding, RiskRegister } from '../types';
import { Tag } from './Primitives';

type SeverityFilter = 'all' | 'high' | 'medium' | 'low';

export function RiskRegisterView({
  register,
  onInvestigate,
  onInspectDocument,
}: {
  register: RiskRegister;
  onInvestigate: (finding: RiskFinding) => void;
  onInspectDocument: (documentId: string) => void;
}) {
  const [filter, setFilter] = useState<SeverityFilter>('all');
  const [query, setQuery] = useState('');

  const { summary, findings } = register;
  const total = Math.max(summary.total, 1);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((item) => {
      if (filter !== 'all' && item.severity !== filter) return false;
      if (!q) return true;
      return `${item.id} ${item.text} ${item.owner} ${item.document}`.toLowerCase().includes(q);
    });
  }, [filter, findings, query]);

  return (
    <section className="secondary-view">
      <div className="page-intro">
        <div>
          <span className="section-label">CROSS-VAULT INTELLIGENCE</span>
          <h2>Risk &amp; compliance register</h2>
          <p>Structured findings automatically extracted across engineering, security, and legal documents in your local vault.</p>
        </div>
      </div>

      <div className="kpi-strip">
        <div className="kpi-card">
          <small>TOTAL FINDINGS</small>
          <strong>{summary.total}</strong>
          <span>{summary.documents_scanned} document{summary.documents_scanned === 1 ? '' : 's'} scanned</span>
        </div>
        <div className="kpi-card sev-high">
          <small>CRITICAL / HIGH</small>
          <strong>{summary.high}</strong>
          <span>Hold sign-off until closed</span>
        </div>
        <div className="kpi-card sev-medium">
          <small>MEDIUM</small>
          <strong>{summary.medium}</strong>
          <span>Time-bound remediation</span>
        </div>
        <div className="kpi-card sev-low">
          <small>LOW</small>
          <strong>{summary.low}</strong>
          <span>Routine tracking</span>
        </div>
      </div>

      {summary.total > 0 && (
        <div className="severity-bar" aria-label="Risk severity distribution">
          <span className="bar-high" style={{ width: `${(summary.high / total) * 100}%` }} />
          <span className="bar-medium" style={{ width: `${(summary.medium / total) * 100}%` }} />
          <span className="bar-low" style={{ width: `${(summary.low / total) * 100}%` }} />
        </div>
      )}

      <div className="register-controls">
        <div className="filter-pills" role="tablist" aria-label="Filter by severity">
          {(['all', 'high', 'medium', 'low'] as const).map((key) => (
            <button
              aria-selected={filter === key}
              className={`pill-btn ${filter === key ? 'active' : ''}`}
              key={key}
              role="tab"
              type="button"
              onClick={() => setFilter(key)}
            >
              {key.toUpperCase()}
            </button>
          ))}
        </div>
        <label className="search-field register-search">
          <Search size={14} />
          <input
            placeholder="Filter by ID, owner, or document..."
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
      </div>

      <div className="table-card">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Severity</th>
              <th>Finding</th>
              <th>Owner</th>
              <th>Due</th>
              <th>Source</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {visible.length ? visible.map((item) => (
              <tr key={`${item.document_id ?? item.document}-${item.id}`}>
                <td><strong className="mono-id">{item.id}</strong></td>
                <td>
                  <Tag tone={item.severity === 'high' ? 'red' : item.severity === 'medium' ? 'amber' : 'green'}>
                    {item.raw_severity}
                  </Tag>
                </td>
                <td className="finding-cell">{item.text}</td>
                <td>{item.owner}</td>
                <td><span className="mono-sm">{item.due}</span></td>
                <td>
                  {item.document_id ? (
                    <button
                      className="link-btn"
                      type="button"
                      onClick={() => onInspectDocument(item.document_id!)}
                    >
                      {item.document}
                    </button>
                  ) : item.document}
                </td>
                <td>
                  <button className="row-action" type="button" onClick={() => onInvestigate(item)}>
                    Investigate
                    <ArrowRight size={13} />
                  </button>
                </td>
              </tr>
            )) : (
              <tr>
                <td colSpan={7}>
                  <span className="empty-inline"><ShieldAlert size={14} /> No findings match the current filter.</span>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
