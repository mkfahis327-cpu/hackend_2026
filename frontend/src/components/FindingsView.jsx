import React, { useMemo, useState } from 'react';
import { Filter, RefreshCw, Search } from 'lucide-react';
import { SeverityBadge } from './SeverityBadge';

const STATUS_OPTIONS = ['Open', 'Reviewing', 'Resolved', 'False Positive'];

export function FindingsView({
  findings,
  onRefreshFindings,
  onUpdateStatus,
  onSelectFinding,
  loading,
}) {
  const [severity, setSeverity] = useState('all');
  const [status, setStatus] = useState('all');
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (severity !== 'all' && String(f.severity).toLowerCase() !== severity.toLowerCase()) return false;
      if (status !== 'all' && String(f.status).toLowerCase() !== status.toLowerCase()) return false;
      if (q) {
        const hay = `${f.title} ${f.asset} ${f.rule_id} ${f.category} ${f.detail}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, severity, status, query]);

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> SQLITE FINDINGS REGISTER
          </div>
          <h1>Findings & triage register</h1>
          <p>
            Search, filter, update remediation status in SQLite, or click any row for evidence and Ollama AI analysis.
          </p>
        </div>
        <button type="button" className="btn btn-ghost" onClick={onRefreshFindings} disabled={loading}>
          <RefreshCw size={14} className={loading ? 'spin' : ''} /> Refresh from SQLite
        </button>
      </div>

      <div className="panel">
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center', marginBottom: 14 }}>
          <div style={{ position: 'relative', flex: '1 1 240px' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 11, color: '#7a8da6' }} />
            <input
              className="input"
              style={{ paddingLeft: 32 }}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by title, rule ID, asset, or category..."
            />
          </div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
            <Filter size={14} color="#7a8da6" />
            {['all', 'Critical', 'High', 'Medium', 'Low', 'Info'].map((sev) => (
              <button
                key={sev}
                type="button"
                className={`tab-btn ${severity === sev ? 'active' : ''}`}
                onClick={() => setSeverity(sev)}
              >
                {sev === 'all' ? 'All severities' : sev}
              </button>
            ))}
          </div>
          <select
            className="select"
            style={{ width: 'auto' }}
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="all">Status: All</option>
            {STATUS_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>{opt}</option>
            ))}
          </select>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Finding & Rule</th>
                <th>Source</th>
                <th>Asset</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: 28, color: '#7d8fa6' }}>
                    No findings match your filters. Run a Website, ZIP, or Lab scan to record findings in SQLite.
                  </td>
                </tr>
              ) : (
                filtered.map((f, idx) => (
                  <tr key={f.id || idx} className="hoverable" onClick={() => onSelectFinding(f)}>
                    <td>
                      <SeverityBadge value={f.severity} />
                    </td>
                    <td>
                      <b style={{ display: 'block', color: '#e6effb' }}>{f.title}</b>
                      <small className="mono" style={{ color: '#7f93ad', fontSize: 10 }}>
                        {f.rule_id} · {f.category}
                      </small>
                    </td>
                    <td>
                      <span className="pill">{f.source || 'Scanner'}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 11, color: '#9eb2ca' }}>
                      {f.asset}
                      {f.line_number ? `:${f.line_number}` : ''}
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <select
                        className="select"
                        style={{ width: 'auto', padding: '4px 8px', fontSize: 11 }}
                        value={f.status || 'Open'}
                        disabled={!f.id || f.id <= 0}
                        onChange={(e) => onUpdateStatus(f.id, e.target.value)}
                      >
                        {STATUS_OPTIONS.map((opt) => (
                          <option key={opt} value={opt}>{opt}</option>
                        ))}
                      </select>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
