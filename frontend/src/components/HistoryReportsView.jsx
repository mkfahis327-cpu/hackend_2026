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
import { fetchScanComparison, reportUrl } from '../api';

export function HistoryReportsView({
  mode,
  history,
  activeScan,
  onLoadScan,
  onSelectReportScan,
  onDeleteScan,
  onRefresh,
}) {
  const [typeFilter, setTypeFilter] = useState('all');
  const [reportScanId, setReportScanId] = useState(activeScan?.id || null);
  const [markdown, setMarkdown] = useState('');
  const [copied, setCopied] = useState(false);
  const [comparison, setComparison] = useState(null);
  const [comparisonError, setComparisonError] = useState('');
  const items = history.filter((h) => typeFilter === 'all' || h.scan_type === typeFilter);
  const selectedMeta = history.find((h) => h.id === reportScanId) || (activeScan?.id === reportScanId ? activeScan : null);

  useEffect(() => {
    if (activeScan?.id) {
      setReportScanId(activeScan.id);
    } else if (!reportScanId && history.length > 0) {
      setReportScanId(history[0].id);
    }
  }, [activeScan?.id, history]);

  useEffect(() => {
    if (!reportScanId) {
      setMarkdown('');
      return;
    }
    fetch(reportUrl(reportScanId, 'md'))
      .then((r) => (r.ok ? r.text() : ''))
      .then((txt) => setMarkdown(txt))
      .catch(() => setMarkdown(''));
  }, [reportScanId, activeScan?.ai_analysis]);

  useEffect(() => {
    if (!reportScanId || selectedMeta?.scan_type !== 'website') {
      setComparison(null);
      setComparisonError('');
      return undefined;
    }
    let active = true;
    setComparison(null);
    setComparisonError('');
    fetchScanComparison(reportScanId)
      .then((data) => {
        if (active) setComparison(data);
      })
      .catch((err) => {
        if (active) setComparisonError(err.message || 'Unable to compare scans.');
      });
    return () => {
      active = false;
    };
  }, [reportScanId, selectedMeta?.scan_type]);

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
            <span /> UNIFIED SCAN HISTORY & REPORT STUDIO
          </div>
          <h1>History & Reports</h1>
          <p>
            {mode === 'simple'
              ? 'View your past security checkups and download ready-to-share PDF reports in one click.'
              : 'Chronological SQLite scan archive paired with ReportLab PDF, Markdown, and raw JSON report export.'}
          </p>
        </div>
        <button type="button" className="btn btn-ghost" onClick={onRefresh}>
          <RefreshCw size={14} /> Refresh archive
        </button>
      </div>

      <div className="notice info" style={{ marginBottom: 15, marginTop: 0 }}>
        <span>
          <b>How History &amp; Reports work together:</b> <b>Scan History</b> (left) lets you browse, filter, reload, or delete past runs. Selecting any scan opens it in the <b>Report Studio</b> (right) to preview and export PDF, Markdown, or JSON.
        </span>
      </div>

      <div className="two-col">
        {/* Left: Assessment History Archive */}
        <section className="panel" style={{ marginTop: 0 }}>
          <div className="panel-head">
            <div>
              <h3>1. Assessment History ({items.length})</h3>
              <p>Saved Website, Software ZIP &amp; Code scans</p>
            </div>
          </div>

          {mode === 'advanced' && (
            <div className="tab-bar">
              {[
                ['all', 'All'],
                ['website', 'Website'],
                ['software', 'Software ZIP'],
                ['lab', 'Code / Lab'],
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
          )}

          {items.length === 0 ? (
            <div className="empty-state">No saved scans yet. Run a scan to archive it in SQLite.</div>
          ) : (
            <div style={{ display: 'grid', gap: 8 }}>
              {items.map((h) => {
                const isSelected = h.id === reportScanId;
                return (
                  <div
                    key={h.id}
                    className="panel"
                    style={{
                      marginTop: 0,
                      padding: 12,
                      background: isSelected ? '#12273c' : '#09111d',
                      borderColor: isSelected ? '#22c5dd' : '#1b293e',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                      <div className="history-icon">
                        {h.scan_type === 'website' ? (
                          <Globe2 size={14} />
                        ) : h.scan_type === 'software' ? (
                          <PackageSearch size={14} />
                        ) : (
                          <FlaskConical size={14} />
                        )}
                      </div>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <b style={{ fontSize: 12, display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {h.target}
                        </b>
                        <small style={{ fontSize: 10.5, color: '#8496ae' }}>
                          #{h.id} · {String(h.scan_type || 'website').toUpperCase()} · {new Date(h.created_at).toLocaleString()}
                        </small>
                      </div>
                      <span className="pill">{h.summary?.total ?? 0} issues</span>
                    </div>

                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
                      <button
                        type="button"
                        className={`btn btn-sm ${isSelected ? 'btn-scan' : 'btn-outline'}`}
                        onClick={() => {
                          setReportScanId(h.id);
                          onSelectReportScan?.(h.id);
                        }}
                      >
                        <FileText size={12} /> {isSelected ? 'Previewing report' : 'Open report'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => onLoadScan(h.id)}
                      >
                        Load into scanner
                      </button>
                      <a className="btn btn-ghost btn-sm" href={reportUrl(h.id, 'pdf')} target="_blank" rel="noreferrer">
                        <Download size={12} /> PDF
                      </a>
                      {mode === 'advanced' && (
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          style={{ marginLeft: 'auto' }}
                          onClick={() => onDeleteScan(h.id)}
                          title="Delete scan"
                        >
                          <Trash2 size={12} />
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Right: Report Studio */}
        <section className="panel" style={{ marginTop: 0 }}>
          <div className="panel-head">
            <div>
              <h3>2. Report Studio {selectedMeta ? `· #${selectedMeta.id}` : ''}</h3>
              <p>
                {selectedMeta
                  ? `Target: ${selectedMeta.target}`
                  : 'Select a historical scan on the left to preview and export'}
              </p>
            </div>
          </div>

          {!reportScanId ? (
            <div className="empty-state">Select any scan from History to generate PDF, Markdown, or JSON reports.</div>
          ) : (
            <>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
                <a className="btn btn-scan btn-sm" href={reportUrl(reportScanId, 'pdf')} target="_blank" rel="noreferrer">
                  <Download size={14} /> Export PDF Report
                </a>
                {mode === 'advanced' && (
                  <>
                    <a className="btn btn-outline btn-sm" href={reportUrl(reportScanId, 'md')} target="_blank" rel="noreferrer">
                      <FileText size={14} /> Download .md
                    </a>
                    <a className="btn btn-ghost btn-sm" href={reportUrl(reportScanId, 'json')} target="_blank" rel="noreferrer">
                      <Download size={14} /> Download .json
                    </a>
                    <button type="button" className="btn btn-ghost btn-sm" onClick={copyMarkdown} disabled={!markdown}>
                      {copied ? <Check size={14} color="#34d399" /> : <Copy size={14} />}
                      {copied ? 'Copied' : 'Copy Markdown'}
                    </button>
                  </>
                )}
              </div>

              {selectedMeta?.summary && (
                <div className="intel-grid" style={{ marginBottom: 12 }}>
                  <div className="intel-item"><span>TOTAL</span><b>{selectedMeta.summary.total ?? 0}</b></div>
                  <div className="intel-item"><span>CRITICAL / HIGH</span><b>{(selectedMeta.summary.critical || 0) + (selectedMeta.summary.high || 0)}</b></div>
                  <div className="intel-item"><span>MEDIUM</span><b>{selectedMeta.summary.medium || 0}</b></div>
                  <div className="intel-item"><span>LOW / INFO</span><b>{(selectedMeta.summary.low || 0) + (selectedMeta.summary.info || 0)}</b></div>
                </div>
              )}

              {selectedMeta?.scan_type === 'website' && (
                <section className="panel" style={{ background: '#09111d', margin: '0 0 12px', padding: 14 }}>
                  <div className="panel-head">
                    <div>
                      <h3>Continuous improvement</h3>
                      <p>
                        {comparison?.has_baseline
                          ? `Compared with scan #${comparison.previous_scan.id}`
                          : 'Change tracking for this website'}
                      </p>
                    </div>
                  </div>
                  {comparisonError ? (
                    <div className="notice">{comparisonError}</div>
                  ) : comparison?.has_baseline ? (
                    <>
                      <div className="intel-grid" style={{ marginBottom: 10 }}>
                        <div className="intel-item"><span>NEW</span><b>{comparison.newly_detected.length}</b></div>
                        <div className="intel-item"><span>RESOLVED</span><b>{comparison.resolved.length}</b></div>
                        <div className="intel-item"><span>REPEATED</span><b>{comparison.repeated.length}</b></div>
                        <div className="intel-item"><span>CONFIG CHANGES</span><b>{comparison.configuration_changes.length}</b></div>
                      </div>
                      {[
                        ['Newly detected vulnerabilities', comparison.newly_detected],
                        ['Resolved vulnerabilities', comparison.resolved],
                        ['Repeated findings', comparison.repeated],
                      ].map(([label, entries]) => (
                        <div key={label} style={{ marginBottom: 8 }}>
                          <b style={{ fontSize: 11, color: '#b7cae0' }}>{label}</b>
                          {entries.length ? (
                            <ul style={{ margin: '4px 0', paddingLeft: 18, fontSize: 11, color: '#9ab0c7' }}>
                              {entries.map((entry, idx) => (
                                <li key={`${entry.rule_id}-${entry.title}-${idx}`}>
                                  {entry.assessment_status === 'potential_vulnerability' ? 'Potential · unverified: ' : 'Observed · impact unverified: '}
                                  {entry.title} ({entry.severity})
                                </li>
                              ))}
                            </ul>
                          ) : <p style={{ fontSize: 11, color: '#718199', margin: '4px 0' }}>None</p>}
                        </div>
                      ))}
                      <div>
                        <b style={{ fontSize: 11, color: '#b7cae0' }}>Security configuration changes</b>
                        {comparison.configuration_changes.length ? (
                          <ul style={{ margin: '4px 0', paddingLeft: 18, fontSize: 11, color: '#9ab0c7' }}>
                            {comparison.configuration_changes.map((change) => (
                              <li key={change.setting}>
                                <span className="mono">{change.setting}</span>: {JSON.stringify(change.before)} → {JSON.stringify(change.after)}
                              </li>
                            ))}
                          </ul>
                        ) : <p style={{ fontSize: 11, color: '#718199', margin: '4px 0' }}>No tracked configuration changes</p>}
                      </div>
                    </>
                  ) : (
                    <p style={{ fontSize: 11, color: '#8496ae', margin: 0 }}>
                      {comparison?.reason || 'Loading comparison…'}
                    </p>
                  )}
                </section>
              )}

              <pre className="code-box" style={{ maxHeight: '56vh' }}>
                {markdown || 'Loading report preview...'}
              </pre>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
