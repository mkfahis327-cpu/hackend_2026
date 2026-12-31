import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileText,
  FlaskConical,
  Globe2,
  PackageSearch,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import { reportUrl } from '../api';

export function ScanHistoryView({
  history,
  onLoadScan,
  onDeleteScan,
  onRefresh,
}) {
  const [typeFilter, setTypeFilter] = useState('all');

  const items = history.filter((h) => typeFilter === 'all' || h.scan_type === typeFilter);

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> SQLITE PERSISTENCE LOG
          </div>
          <h1>Scan history</h1>
          <p>Browse, reload, export, or delete any saved Website, Software ZIP, or Vulnerability Lab scan.</p>
        </div>
        <button type="button" className="btn btn-ghost" onClick={onRefresh}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      <div className="panel">
        <div className="tab-bar">
          {[
            ['all', 'All scans'],
            ['website', 'Website'],
            ['software', 'Software ZIP'],
            ['lab', 'Lab / Code'],
          ].map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`tab-btn ${typeFilter === id ? 'active' : ''}`}
              onClick={() => setTypeFilter(id)}
            >
              {label}
            </button>
          ))}
        </div>

        {items.length === 0 ? (
          <div className="empty-state">No saved scans found for this filter.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Type</th>
                  <th>Target</th>
                  <th>Findings</th>
                  <th>Timestamp</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((h) => (
                  <tr key={h.id}>
                    <td className="mono">#{h.id}</td>
                    <td>
                      <span className="pill">
                        {h.scan_type === 'website' ? (
                          <Globe2 size={11} />
                        ) : h.scan_type === 'software' ? (
                          <PackageSearch size={11} />
                        ) : (
                          <FlaskConical size={11} />
                        )}
                        {String(h.scan_type || 'website').toUpperCase()}
                      </span>
                    </td>
                    <td>
                      <b>{h.target}</b>
                      {h.has_ai_analysis && (
                        <small style={{ display: 'block', color: '#5ee0b4', fontSize: 10 }}>
                          AI analyzed ({h.ai_model || 'Ollama'})
                        </small>
                      )}
                    </td>
                    <td className="mono">
                      {h.summary?.total ?? 0} ({h.summary?.critical || 0}C / {h.summary?.high || 0}H / {h.summary?.medium || 0}M)
                    </td>
                    <td style={{ fontSize: 11, color: '#8496ae' }}>
                      {new Date(h.created_at).toLocaleString()}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div style={{ display: 'inline-flex', gap: 6 }}>
                        <button type="button" className="btn btn-primary btn-sm" onClick={() => onLoadScan(h.id)}>
                          Load
                        </button>
                        <a className="btn btn-outline btn-sm" href={reportUrl(h.id, 'pdf')} target="_blank" rel="noreferrer">
                          PDF
                        </a>
                        <a className="btn btn-ghost btn-sm" href={reportUrl(h.id, 'json')} target="_blank" rel="noreferrer">
                          JSON
                        </a>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => onDeleteScan(h.id)}
                          title="Delete scan"
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export function ReportsView({ activeScan, history, onLoadScan }) {
  const [markdown, setMarkdown] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!activeScan?.id) {
      setMarkdown('');
      return;
    }
    fetch(reportUrl(activeScan.id, 'md'))
      .then((r) => (r.ok ? r.text() : ''))
      .then((txt) => setMarkdown(txt))
      .catch(() => setMarkdown(''));
  }, [activeScan?.id, activeScan?.ai_analysis]);

  function copyMarkdown() {
    if (!markdown) return;
    navigator.clipboard?.writeText(markdown).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> REPORTLAB PDF · MARKDOWN · JSON
          </div>
          <h1>Security reports center</h1>
          <p>Export executive PDF reports (ReportLab), raw JSON payloads, or structured Markdown audits from SQLite scans.</p>
        </div>
        {activeScan?.id && (
          <div className="heading-actions">
            <a className="btn btn-scan" href={reportUrl(activeScan.id, 'pdf')} target="_blank" rel="noreferrer">
              <Download size={14} /> Export PDF
            </a>
            <a className="btn btn-outline" href={reportUrl(activeScan.id, 'md')} target="_blank" rel="noreferrer">
              <FileText size={14} /> Download .md
            </a>
            <a className="btn btn-ghost" href={reportUrl(activeScan.id, 'json')} target="_blank" rel="noreferrer">
              <Download size={14} /> Download .json
            </a>
            <button type="button" className="btn btn-ghost" onClick={copyMarkdown} disabled={!markdown}>
              {copied ? <Check size={14} color="#34d399" /> : <Copy size={14} />}
              {copied ? 'Copied' : 'Copy Markdown'}
            </button>
          </div>
        )}
      </div>

      {!activeScan?.id ? (
        <div className="panel">
          <div className="empty-state">
            Select or run a scan first to preview and export PDF, Markdown, and JSON reports.
            {history.length > 0 && (
              <div style={{ marginTop: 12, display: 'flex', justifyContent: 'center', gap: 8, flexWrap: 'wrap' }}>
                {history.slice(0, 4).map((h) => (
                  <button key={h.id} type="button" className="btn btn-primary btn-sm" onClick={() => onLoadScan(h.id)}>
                    Load #{h.id}: {h.target}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="panel">
          <div className="panel-head">
            <div>
              <h3>Markdown preview · Scan #{activeScan.id} ({activeScan.target})</h3>
              <p>Separates confirmed scanner observations from AI-generated hypotheses</p>
            </div>
          </div>
          <pre className="code-box" style={{ maxHeight: '64vh' }}>
            {markdown || 'Loading report preview...'}
          </pre>
        </div>
      )}
    </div>
  );
}
