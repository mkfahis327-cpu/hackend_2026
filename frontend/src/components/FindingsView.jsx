import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  ExternalLink,
  Filter,
  PackageSearch,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  checkOsvDependencies,
  fetchCveCorrelation,
  searchNvdCves,
} from '../api';
import { SeverityBadge } from './SeverityBadge';

const STATUS_OPTIONS = ['Open', 'Reviewing', 'Resolved', 'False Positive'];

export function FindingsView({
  mode,
  findings,
  activeScan,
  onRefreshFindings,
  onUpdateStatus,
  onSelectFinding,
  onStudyThreat,
  loading,
}) {
  const [subTab, setSubTab] = useState('register');
  const [severity, setSeverity] = useState('all');
  const [status, setStatus] = useState('all');
  const [assessmentStatus, setAssessmentStatus] = useState('all');
  const [query, setQuery] = useState('');

  // CVE & CWE Intelligence state
  const [correlation, setCorrelation] = useState({
    cwe_mappings: [],
    suggested_cve_queries: [],
    dependencies: [],
  });
  const [cveQuery, setCveQuery] = useState('');
  const [cveResults, setCveResults] = useState(null);
  const [cveBusy, setCveBusy] = useState(false);
  const [cveError, setCveError] = useState('');

  // OSV Package Check state
  const [osvResults, setOsvResults] = useState(null);
  const [osvBusy, setOsvBusy] = useState(false);
  const [manualPkg, setManualPkg] = useState('requests==2.31.0');
  const [manualEcosystem, setManualEcosystem] = useState('PyPI');

  useEffect(() => {
    fetchCveCorrelation(activeScan?.id)
      .then((d) => {
        setCorrelation(d);
        if (!cveQuery && d.suggested_cve_queries?.length) {
          setCveQuery(d.suggested_cve_queries[0]);
        }
      })
      .catch(() => {});
  }, [activeScan?.id, findings.length]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (severity !== 'all' && String(f.severity).toLowerCase() !== severity.toLowerCase()) return false;
      if (status !== 'all' && String(f.status).toLowerCase() !== status.toLowerCase()) return false;
      if (assessmentStatus !== 'all' && (f.assessment_status || 'confirmed_observation') !== assessmentStatus) return false;
      if (q) {
        const hay = `${f.title} ${f.asset} ${f.rule_id} ${f.category} ${f.detail}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, severity, status, assessmentStatus, query]);

  async function runNvdSearch(overrideQuery) {
    const term = (overrideQuery ?? cveQuery).trim();
    if (!term) return;
    setCveQuery(term);
    setCveBusy(true);
    setCveError('');
    try {
      const data = await searchNvdCves(term, 8);
      setCveResults(data);
    } catch (err) {
      setCveError(err.message || 'NVD CVE search failed');
    } finally {
      setCveBusy(false);
    }
  }

  async function runOsvCheck(pkgList) {
    if (!pkgList?.length) return;
    setOsvBusy(true);
    setCveError('');
    try {
      const data = await checkOsvDependencies(pkgList);
      setOsvResults(data);
    } catch (err) {
      setCveError(err.message || 'OSV.dev package check failed');
    } finally {
      setOsvBusy(false);
    }
  }

  function handleManualOsvCheck(e) {
    e.preventDefault();
    const clean = manualPkg.trim();
    if (!clean) return;
    const [name, version] = clean.includes('==')
      ? clean.split('==', 2)
      : clean.includes('@') && !clean.startsWith('@')
        ? clean.split('@', 2)
        : [clean, undefined];
    runOsvCheck([{ name: name.trim(), version: version?.trim() || undefined, ecosystem: manualEcosystem }]);
  }

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> SQLITE FINDINGS &amp; CVE INTELLIGENCE
          </div>
          <h1>Findings &amp; CVE Intelligence</h1>
          <p>
            {mode === 'simple'
              ? 'Track what was found, mark items resolved, learn in the Lab, or look up known CVEs.'
              : 'Triage SQLite findings, correlate CWE/OWASP classes, query NIST NVD CVE 2.0, and check dependencies against OSV.dev.'}
          </p>
        </div>
        <div className="heading-actions">
          <div className="tab-bar" style={{ marginBottom: 0, borderBottom: 0, paddingBottom: 0 }}>
            <button
              type="button"
              className={`tab-btn ${subTab === 'register' ? 'active' : ''}`}
              onClick={() => setSubTab('register')}
            >
              Findings Register ({findings.length})
            </button>
            <button
              type="button"
              className={`tab-btn ${subTab === 'cve' ? 'active' : ''}`}
              onClick={() => setSubTab('cve')}
            >
              <ShieldAlert size={14} /> CVE Intelligence ({correlation.cwe_mappings?.length || 0} CWEs)
            </button>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onRefreshFindings} disabled={loading}>
            <RefreshCw size={14} className={loading ? 'spin' : ''} /> Refresh
          </button>
        </div>
      </div>

      {subTab === 'register' ? (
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
                  {sev === 'all' ? 'All' : sev}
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

          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 12 }}>
            {[
              ['all', 'All assessments'],
              ['confirmed_observation', `Confirmed observations (${findings.filter((f) => (f.assessment_status || 'confirmed_observation') === 'confirmed_observation').length})`],
              ['potential_vulnerability', `Potential vulnerabilities (${findings.filter((f) => f.assessment_status === 'potential_vulnerability').length})`],
            ].map(([value, label]) => (
              <button
                key={value}
                type="button"
                className={`tab-btn ${assessmentStatus === value ? 'active' : ''}`}
                onClick={() => setAssessmentStatus(value)}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="notice info" style={{ marginTop: 0, marginBottom: 12 }}>
            <span>
              Confirmed observations mean the scanner saw the reported behavior/configuration; they do not prove exploitability.
              Potential vulnerabilities are heuristic/static matches that need manual validation.
            </span>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding &amp; Rule</th>
                  <th>Assessment</th>
                  {mode === 'advanced' && <th>Source</th>}
                  <th>Asset</th>
                  <th>Learn</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={mode === 'advanced' ? 7 : 6} style={{ textAlign: 'center', padding: 28, color: '#7d8fa6' }}>
                      No findings match your filters. Run a Website, Software ZIP, or Code scan to record findings in SQLite.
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
                        {f.assessment_status === 'potential_vulnerability'
                          ? <span className="pill warn">Potential · unverified</span>
                          : <span className="pill good">Observed · exploitability unverified</span>}
                      </td>
                      {mode === 'advanced' && (
                        <td>
                          <span className="pill">{f.source || 'Scanner'}</span>
                        </td>
                      )}
                      <td className="mono" style={{ fontSize: 11, color: '#9eb2ca' }}>
                        {f.asset}
                        {f.line_number ? `:${f.line_number}` : ''}
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => onStudyThreat(f.rule_id)}
                        >
                          <BookOpen size={12} /> Study
                        </button>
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
      ) : (
        /* CVE & CWE INTELLIGENCE PANEL */
        <div style={{ display: 'grid', gap: 15 }}>
          <div className="notice info" style={{ marginTop: 0 }}>
            <span>
              <b>Advisory CVE Intelligence:</b> CWE/OWASP mappings correlate your detected findings to standard weakness classes. Live NVD CVE 2.0 and OSV.dev lookups query official public databases on demand without guessing unverified CVEs.
            </span>
          </div>

          {/* 1. Correlated CWE / OWASP classes */}
          <section className="panel" style={{ marginTop: 0 }}>
            <div className="panel-head">
              <div>
                <h3>Correlated Weakness Classes (CWE &amp; OWASP)</h3>
                <p>
                  {activeScan
                    ? `Mapped from active scan #${activeScan.id} (${activeScan.target})`
                    : 'Mapped across all persisted SQLite findings'}
                </p>
              </div>
              <ShieldCheck size={18} color="#5ee0b4" />
            </div>

            {!correlation.cwe_mappings?.length ? (
              <div className="empty-state">
                No correlated findings yet. Run a website or software scan first, or search NIST NVD directly below.
              </div>
            ) : (
              <div className="two-col">
                {correlation.cwe_mappings.map((item) => (
                  <div key={item.cwe} className="panel" style={{ marginTop: 0, background: '#09111d', padding: 14 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <span className="pill warn mono">{item.cwe}</span>
                      <span className="pill">{item.finding_count} finding(s)</span>
                    </div>
                    <b style={{ display: 'block', marginTop: 8, fontSize: 13.5, color: '#edf4fd' }}>
                      {item.name}
                    </b>
                    <div style={{ fontSize: 11, color: '#7dd3fc', marginTop: 4 }}>{item.owasp}</div>
                    <p style={{ fontSize: 12, color: '#9ab0c7', lineHeight: 1.5, margin: '8px 0 10px' }}>
                      {item.reference_note}
                    </p>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="mono" style={{ fontSize: 10.5, color: '#7f93ad' }}>
                        Rules: {item.matched_rules.join(', ')}
                      </span>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => runNvdSearch(item.search_keyword)}
                      >
                        <Search size={12} /> Lookup Related CVEs
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* 2. Live NIST NVD CVE 2.0 Search */}
          <section className="panel" style={{ marginTop: 0 }}>
            <div className="panel-head">
              <div>
                <h3>Live NIST NVD CVE 2.0 Lookup</h3>
                <p>Search by CVE ID (e.g., CVE-2024-3094) or detected technology/header banner (e.g., nginx, OpenSSL)</p>
              </div>
            </div>

            {correlation.suggested_cve_queries?.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 10, alignItems: 'center' }}>
                <span style={{ fontSize: 11, color: '#8496ae' }}>Detected stack suggestions:</span>
                {correlation.suggested_cve_queries.map((q) => (
                  <button
                    key={q}
                    type="button"
                    className="tab-btn"
                    onClick={() => runNvdSearch(q)}
                  >
                    {q}
                  </button>
                ))}
              </div>
            )}

            <form
              onSubmit={(e) => {
                e.preventDefault();
                runNvdSearch();
              }}
              style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}
            >
              <input
                className="input mono"
                style={{ flex: '1 1 260px' }}
                value={cveQuery}
                onChange={(e) => setCveQuery(e.target.value)}
                placeholder="Enter CVE-YYYY-NNNN or software keyword (e.g. nginx 1.18, fastapi, openssl)"
              />
              <button type="submit" className="btn btn-scan" disabled={cveBusy || !cveQuery.trim()}>
                {cveBusy ? <RefreshCw size={14} className="spin" /> : <Search size={14} />}
                {cveBusy ? 'Querying NVD…' : 'Search NVD'}
              </button>
            </form>

            {cveError && (
              <div className="notice" style={{ marginTop: 12 }}>
                <AlertTriangle size={15} />
                <span>{cveError}</span>
              </div>
            )}

            {cveResults && (
              <div style={{ marginTop: 14, display: 'grid', gap: 10 }}>
                <div style={{ fontSize: 11.5, color: '#8496ae' }}>
                  {cveResults.source} · {cveResults.total_results} total match(es) for &ldquo;{cveResults.query}&rdquo; (showing {cveResults.items?.length || 0})
                </div>
                {cveResults.items?.length === 0 ? (
                  <div className="empty-state">No CVEs returned for &ldquo;{cveResults.query}&rdquo;.</div>
                ) : (
                  cveResults.items.map((cve) => (
                    <div key={cve.id} className="panel" style={{ marginTop: 0, background: '#09111d', padding: 13 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <b className="mono" style={{ color: '#7dd3fc', fontSize: 13 }}>{cve.id}</b>
                          <SeverityBadge value={cve.severity} />
                          {cve.cvss_score != null && (
                            <span className="pill mono">CVSS {cve.cvss_score}</span>
                          )}
                          {cve.cwes?.slice(0, 3).map((c) => (
                            <span key={c} className="pill mono">{c}</span>
                          ))}
                        </div>
                        <a href={cve.nvd_url} target="_blank" rel="noreferrer" className="btn btn-ghost btn-sm">
                          NVD <ExternalLink size={12} />
                        </a>
                      </div>
                      <p style={{ margin: '8px 0 0', fontSize: 12, color: '#c4d5e9', lineHeight: 1.55 }}>
                        {cve.description}
                      </p>
                    </div>
                  ))
                )}
              </div>
            )}
          </section>

          {/* 3. OSV.dev Software Dependency Vulnerability Check */}
          <section className="panel" style={{ marginTop: 0 }}>
            <div className="panel-head">
              <div>
                <h3>Dependency Vulnerability Check (OSV.dev)</h3>
                <p>Check packages extracted from uploaded ZIP manifests or test any PyPI / npm package directly</p>
              </div>
              <PackageSearch size={18} color="#7dd3fc" />
            </div>

            {correlation.dependencies?.length > 0 && (
              <div style={{ marginBottom: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 8 }}>
                  <span style={{ fontSize: 12, color: '#c4d5e9' }}>
                    Extracted <b>{correlation.dependencies.length}</b> package(s) from ZIP scan manifests
                  </span>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={osvBusy}
                    onClick={() => runOsvCheck(correlation.dependencies)}
                  >
                    {osvBusy ? <RefreshCw size={13} className="spin" /> : <ShieldAlert size={13} />}
                    Scan Extracted Dependencies via OSV.dev
                  </button>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {correlation.dependencies.slice(0, 12).map((d, i) => (
                    <span key={i} className="pill mono">
                      {d.ecosystem}: {d.name}{d.version ? `==${d.version}` : ''}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <form onSubmit={handleManualOsvCheck} style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <select
                className="select"
                style={{ width: 110 }}
                value={manualEcosystem}
                onChange={(e) => setManualEcosystem(e.target.value)}
              >
                <option value="PyPI">PyPI</option>
                <option value="npm">npm</option>
              </select>
              <input
                className="input mono"
                style={{ flex: '1 1 220px' }}
                value={manualPkg}
                onChange={(e) => setManualPkg(e.target.value)}
                placeholder="e.g. requests==2.31.0 or lodash@4.17.20"
              />
              <button type="submit" className="btn btn-outline" disabled={osvBusy}>
                {osvBusy ? <RefreshCw size={14} className="spin" /> : <Search size={14} />}
                Check Package
              </button>
            </form>

            {osvResults && (
              <div style={{ marginTop: 14, display: 'grid', gap: 8 }}>
                {osvResults.results.map((pkg, idx) => (
                  <div key={idx} className="panel" style={{ marginTop: 0, background: '#09111d', padding: 12 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <b className="mono" style={{ fontSize: 12.5 }}>
                        [{pkg.ecosystem}] {pkg.name}{pkg.version ? `==${pkg.version}` : ''}
                      </b>
                      <span className={`pill ${pkg.vuln_count > 0 ? 'bad' : 'good'}`}>
                        {pkg.vuln_count > 0 ? `${pkg.vuln_count} advisory(s)` : 'No OSV advisories'}
                      </span>
                    </div>
                    {pkg.vulns?.length > 0 && (
                      <div style={{ display: 'grid', gap: 4, marginTop: 8 }}>
                        {pkg.vulns.map((v) => (
                          <div key={v.id} style={{ fontSize: 11.5, color: '#cbd8e9', display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                            <span>
                              <b className="mono" style={{ color: '#fda4af' }}>{v.id}</b>: {v.summary}
                            </span>
                            <a href={v.url} target="_blank" rel="noreferrer" style={{ color: '#7dd3fc', whiteSpace: 'nowrap' }}>
                              OSV <ExternalLink size={11} />
                            </a>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
