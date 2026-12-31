import React from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bot,
  Check,
  Clock3,
  Cpu,
  Download,
  FileText,
  Globe2,
  PackageSearch,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import { reportUrl } from '../api';
import { RiskDonut, SeverityBadge } from './SeverityBadge';

function Stat({ label, value, delta, icon: Icon, tone = 'blue' }) {
  return (
    <div className="stat-card">
      <div className={`stat-icon ${tone}`}>
        <Icon size={19} />
      </div>
      <div className="stat-copy">
        <span>{label}</span>
        <strong>{value}</strong>
        <small>{delta}</small>
      </div>
    </div>
  );
}

export function OverviewView({
  target,
  setTarget,
  authorized,
  setAuthorized,
  includeOsint,
  setIncludeOsint,
  busy,
  onRunScan,
  error,
  setError,
  activeScan,
  findings,
  history,
  aiStatus,
  activeModel,
  onExplainActiveScan,
  explaining,
  onSelectFinding,
  onNavigate,
  onLoadScan,
}) {
  const summary = activeScan?.summary || {
    total: findings.length,
    critical: findings.filter((x) => x.severity === 'Critical').length,
    high: findings.filter((x) => x.severity === 'High').length,
    medium: findings.filter((x) => x.severity === 'Medium').length,
    low: findings.filter((x) => x.severity === 'Low').length,
    info: findings.filter((x) => x.severity === 'Info').length,
  };

  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> UNIFIED SECURITY OPERATIONS CENTER
          </div>
          <h1>Security posture & intelligence</h1>
          <p>
            Combines Web Check website intelligence, bounded software ZIP & Lab static scanning, SQLite history, local Ollama AI, and PDF reports.
          </p>
        </div>
        <div className="heading-actions">
          <button type="button" className="btn btn-ghost" onClick={() => onNavigate('software')}>
            <PackageSearch size={15} /> Software & Lab
          </button>
          <button type="button" className="btn btn-ghost" onClick={() => onNavigate('history')}>
            <Clock3 size={15} /> History
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => document.getElementById('overview-target-input')?.focus()}
          >
            <Radar size={15} /> New assessment
          </button>
        </div>
      </div>

      <form className="scan-bar" onSubmit={onRunScan}>
        <div className="scan-icon">
          <Globe2 size={20} />
        </div>
        <div className="scan-input-wrap">
          <label htmlFor="overview-target-input">TARGET WEBSITE URL (SSRF-VALIDATED PUBLIC SCOPE)</label>
          <input
            id="overview-target-input"
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://example.com"
            required
          />
          <div className="scan-options-row">
            <label className="authorization">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
              />
              I own this website or have explicit permission to assess it.
            </label>
            <label className="authorization">
              <input
                type="checkbox"
                checked={includeOsint}
                onChange={(e) => setIncludeOsint(e.target.checked)}
              />
              Include external OSINT (RDAP WHOIS, crt.sh subdomains & DoH)
            </label>
          </div>
        </div>
        <button type="submit" className="btn btn-scan" disabled={busy || !authorized}>
          {busy ? <RefreshCw className="spin" size={16} /> : <Search size={16} />}
          {busy ? 'Scanning…' : 'Start scan'}
        </button>
      </form>

      {error && (
        <div className="notice">
          <AlertTriangle size={16} />
          <span>{error}</span>
          <button type="button" onClick={() => setError('')}>
            <X size={15} />
          </button>
        </div>
      )}

      <div className="section-head">
        <div>
          <h2>Security overview</h2>
          <p>{activeScan ? `Active assessment: ${activeScan.target}` : 'Your unified security workspace at a glance'}</p>
        </div>
        <span className="updated">
          <span /> LIVE OVERVIEW
        </span>
      </div>

      <div className="stats-grid">
        <Stat label="Total findings" value={summary.total} delta="Across active assessment" icon={ShieldAlert} tone="blue" />
        <Stat label="Critical & high" value={(summary.critical || 0) + (summary.high || 0)} delta="Priority remediation" icon={AlertTriangle} tone="red" />
        <Stat label="Medium risk" value={summary.medium || 0} delta="Recommended hardening" icon={Activity} tone="amber" />
        <Stat label="Low / info" value={(summary.low || 0) + (summary.info || 0)} delta="Defense-in-depth" icon={Check} tone="green" />
      </div>

      {activeScan && activeScan.scan_type === 'website' && (
        <section className="panel" style={{ marginTop: 15 }}>
          <div className="panel-head">
            <div>
              <h3>Website intelligence snapshot</h3>
              <p>HTTPX passive response, TLS, WAF, DNS, and Web Check header telemetry</p>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => onNavigate('website')}>
                Full Web Check View <ArrowUpRight size={13} />
              </button>
              {activeScan.id && (
                <a className="btn btn-outline btn-sm" href={reportUrl(activeScan.id, 'pdf')} target="_blank" rel="noreferrer">
                  <Download size={13} /> Export PDF
                </a>
              )}
            </div>
          </div>
          <div className="intel-grid">
            <div className="intel-item">
              <span>FINAL URL</span>
              <b title={activeScan.final_url}>{activeScan.final_url || activeScan.target}</b>
            </div>
            <div className="intel-item">
              <span>HTTP STATUS · LATENCY</span>
              <b>{activeScan.status_code || '—'} · {activeScan.latency_ms ?? '—'} ms</b>
            </div>
            <div className="intel-item">
              <span>SERVER IP · WAF</span>
              <b>{activeScan.server_ip || '—'} · {activeScan.intelligence?.firewall?.primary || 'None'}</b>
            </div>
            <div className="intel-item">
              <span>TLS EXPIRY</span>
              <b>
                {activeScan.intelligence?.ssl_certificate?.days_until_expiry != null
                  ? `${activeScan.intelligence.ssl_certificate.days_until_expiry} days (${activeScan.intelligence.ssl_certificate.version || 'TLS'})`
                  : 'N/A'}
              </b>
            </div>
          </div>
          <div className="intel-checks">
            {[
              ['HTTPS', activeScan.checks?.https],
              ['CSP Header', activeScan.checks?.csp],
              ['HSTS Preload', activeScan.checks?.hsts_preload || activeScan.checks?.hsts],
              ['Frame Guard', activeScan.checks?.x_frame],
              ['DNSSEC DS', activeScan.checks?.dnssec],
              ['WAF Detected', activeScan.checks?.waf],
              ['security.txt', activeScan.checks?.security_txt],
              ['Tech Detected', (activeScan.intelligence?.tech_stack || []).length > 0],
            ].map(([label, ok]) => (
              <div key={label}>
                <span className={ok ? 'check-good' : 'check-bad'}>{ok ? '✓' : '!'}</span>
                <b>{label}</b>
                <small>{ok ? 'Detected' : 'Not detected'}</small>
              </div>
            ))}
          </div>
        </section>
      )}

      <div className="dashboard-grid">
        <section className="panel">
          <div className="panel-head">
            <div>
              <h3>Recent findings</h3>
              <p>Click any observation for evidence, persistent status, or Ollama analysis</p>
            </div>
            <button type="button" className="text-button" onClick={() => onNavigate('findings')}>
              Findings register <ArrowUpRight size={14} />
            </button>
          </div>
          <div>
            {findings.slice(0, 6).map((f, idx) => (
              <div
                className="finding-row clickable"
                key={f.id || idx}
                onClick={() => onSelectFinding(f)}
              >
                <div className={`finding-symbol ${(f.severity || 'info').toLowerCase()}`}>
                  <ShieldAlert size={16} />
                </div>
                <div className="finding-main">
                  <b>{f.title}</b>
                  <small>
                    {f.category} · {f.asset}
                    {f.line_number ? `:${f.line_number}` : ''}
                  </small>
                </div>
                <SeverityBadge value={f.severity} />
                <ArrowUpRight size={15} color="#7587a0" />
              </div>
            ))}
            {findings.length === 0 && (
              <div className="empty-state">No findings in this assessment. Run a Website, ZIP, or Lab scan to inspect results.</div>
            )}
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <div>
              <h3>Risk distribution</h3>
              <p>Findings grouped by severity</p>
            </div>
            <Activity size={17} color="#63cce5" />
          </div>
          <RiskDonut summary={summary} />
          <div className="posture-foot">
            <ShieldCheck size={16} />
            <span>Deterministic passive & static checks only. Verify findings manually.</span>
          </div>
        </section>
      </div>

      <div className="two-col" style={{ marginTop: 15 }}>
        <section className="panel">
          <div className="panel-head">
            <div>
              <h3>SQLite assessment history</h3>
              <p>Recent persisted Website, ZIP & Lab scans</p>
            </div>
            <button type="button" className="text-button" onClick={() => onNavigate('history')}>
              Full history <ArrowUpRight size={14} />
            </button>
          </div>
          {history.length ? (
            history.slice(0, 5).map((h) => (
              <div
                className="history-row clickable"
                key={h.id}
                style={{ cursor: 'pointer' }}
                onClick={() => onLoadScan(h.id)}
              >
                <div className="history-icon">
                  {h.scan_type === 'website' ? <Globe2 size={15} /> : <PackageSearch size={15} />}
                </div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <b style={{ fontSize: 12, display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {h.target}
                  </b>
                  <small style={{ fontSize: 10, color: '#7f8fa6' }}>
                    {String(h.scan_type || 'website').toUpperCase()} · {new Date(h.created_at).toLocaleString()}
                  </small>
                </div>
                <span className="pill">{h.summary?.total ?? 0} findings</span>
              </div>
            ))
          ) : (
            <div className="empty-state">Your saved scans in SQLite will appear here.</div>
          )}
        </section>

        <section className="panel">
          <div className="panel-head">
            <div>
              <h3>Local Ollama AI analyst</h3>
              <p>Private, loopback-only explanations & remediation</p>
            </div>
            <Bot size={19} color="#7dd3fc" />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 12 }}>
            <span className={`pulse-dot ${aiStatus?.available ? '' : 'off'}`} />
            <b>{aiStatus?.available ? 'Connected' : 'Offline'}</b>
            <span className="mono" style={{ marginLeft: 'auto', fontSize: 11, color: '#8496ae' }}>
              {activeModel || aiStatus?.model || 'No model'}
            </span>
          </div>
          <p style={{ fontSize: 12, lineHeight: 1.55, color: '#8b9cb3', margin: '0 0 14px' }}>
            Explain active scan findings, generate prioritized fixes, and export PDF/Markdown/JSON reports without sending evidence off-device.
          </p>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!activeScan?.id || explaining}
              onClick={onExplainActiveScan}
            >
              {explaining ? <RefreshCw size={14} className="spin" /> : <Sparkles size={14} />}
              {explaining ? 'Analyzing…' : 'Explain active scan'}
            </button>
            <button type="button" className="btn btn-outline" onClick={() => onNavigate('ai')}>
              <Cpu size={14} /> AI & HF Hub
            </button>
            {activeScan?.id && (
              <button type="button" className="btn btn-ghost" onClick={() => onNavigate('reports')}>
                <FileText size={14} /> Reports
              </button>
            )}
          </div>
          {activeScan?.ai_analysis && (
            <pre className="code-box" style={{ marginTop: 12, maxHeight: 190 }}>
              {activeScan.ai_analysis}
            </pre>
          )}
        </section>
      </div>
    </>
  );
}
