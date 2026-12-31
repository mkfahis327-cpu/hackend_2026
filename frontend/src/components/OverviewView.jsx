import React from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  BookOpen,
  Bot,
  Check,
  Clock3,
  Cpu,
  Download,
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

function computePostureScore(summary) {
  const penalty =
    (summary.critical || 0) * 24 +
    (summary.high || 0) * 14 +
    (summary.medium || 0) * 7 +
    (summary.low || 0) * 3 +
    (summary.info || 0) * 1;
  const score = Math.max(15, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 45 ? 'D' : 'F';
  const tone = score >= 75 ? 'good' : score >= 55 ? 'warn' : 'bad';
  return { score, grade, tone };
}

export function OverviewView({
  mode,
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
  onStudyThreat,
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

  const posture = computePostureScore(summary);
  const resolvedCount = findings.filter((finding) => finding.status === 'Resolved').length;
  const scannerStatus = aiStatus?.model === 'Backend offline'
    ? 'Offline'
    : aiStatus?.model === 'Checking…'
      ? 'Checking'
      : 'Healthy';

  return (
    <>
      {mode === 'simple' ? (
        <section className="dashboard-hero">
          <div className="dashboard-hero-copy">
            <div className="eyebrow"><span /> NEXT-GEN CYBERSECURITY</div>
            <h1>Detect. Analyse.<br />Stay <em>Secure.</em></h1>
            <p>AI-assisted website security checks with practical findings for a safer digital world.</p>
            <div className="hero-actions">
              <button
                type="button"
                className="btn btn-scan"
                onClick={() => document.getElementById('overview-target-input')?.focus()}
              >
                Start scanning <ArrowUpRight size={15} />
              </button>
              <button type="button" className="btn btn-ghost" onClick={() => onNavigate('help')}>
                Learn more <BookOpen size={14} />
              </button>
            </div>
            <div className="hero-benefits">
              <span><ShieldCheck size={15} /> Evidence-based checks</span>
              <span><Download size={15} /> Detailed reports</span>
              <span><Sparkles size={15} /> Guided insights</span>
            </div>
          </div>
          <div className="dashboard-hero-art" aria-hidden="true">
            <div className="hero-orbit hero-orbit-one" />
            <div className="hero-orbit hero-orbit-two" />
            <div className="hero-shield">
              <ShieldCheck size={92} strokeWidth={1.1} />
              <span><Check size={24} /></span>
            </div>
            <div className="hero-scanline" />
          </div>
        </section>
      ) : (
        <div className="page-heading">
          <div>
            <div className="eyebrow"><span /> UNIFIED SECURITY OPERATIONS CENTER (ADVANCED)</div>
            <h1>Security posture &amp; intelligence</h1>
            <p>Full Web Check telemetry, bounded ZIP/code analysis, CWE/CVE intelligence, SQLite history, and local Ollama AI.</p>
          </div>
          <div className="heading-actions">
            <button type="button" className="btn btn-ghost" onClick={() => onNavigate('lab')}>
              <BookOpen size={15} /> Study Threats
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => onNavigate('software')}>
              <PackageSearch size={15} /> Software &amp; Code
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => document.getElementById('overview-target-input')?.focus()}
            >
              <Radar size={15} /> New check
            </button>
          </div>
        </div>
      )}

      {mode === 'simple' && (
        <div className="stats-grid dashboard-stats">
          <Stat label="Recent scans" value={history.length} delta="Saved assessments" icon={Globe2} tone="blue" />
          <Stat label="Critical issues" value={summary.critical || 0} delta="Prioritize review" icon={AlertTriangle} tone="red" />
          <Stat label="Resolved issues" value={resolvedCount} delta="Marked resolved" icon={Check} tone="green" />
          <Stat label="System status" value={scannerStatus} delta={aiStatus?.available ? `Qwen · ${activeModel || aiStatus.model}` : 'Passive scanner status'} icon={Cpu} tone="amber" />
        </div>
      )}

      <form className="scan-bar" onSubmit={onRunScan}>
        <div className="scan-icon">
          <Globe2 size={20} />
        </div>
        <div className="scan-input-wrap">
          <label htmlFor="overview-target-input">
            {mode === 'simple' ? 'WEBSITE URL TO CHECK' : 'TARGET WEBSITE URL (SSRF-VALIDATED PUBLIC SCOPE)'}
          </label>
          <input
            id="overview-target-input"
            type="url"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://example.com"
            autoComplete="url"
            required
          />
          <div className="scan-options-row">
            <label className="authorization">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
              />
              I own this website or have explicit permission to check it.
            </label>
            {mode === 'advanced' && (
              <label className="authorization">
                <input
                  type="checkbox"
                  checked={includeOsint}
                  onChange={(e) => setIncludeOsint(e.target.checked)}
                />
                Include external OSINT (RDAP WHOIS, crt.sh subdomains &amp; DoH)
              </label>
            )}
          </div>
        </div>
        <button type="submit" className="btn btn-scan" disabled={busy || !authorized}>
          {busy ? <RefreshCw className="spin" size={16} /> : <Search size={16} />}
          {busy ? 'Checking…' : mode === 'simple' ? 'Check Website' : 'Start scan'}
        </button>
      </form>

      {busy && mode === 'simple' && (
        <section className="scan-progress-card" role="status" aria-live="polite">
          <div className="progress-ring" aria-hidden="true"><RefreshCw size={22} className="spin" /></div>
          <div className="progress-copy">
            <b>Security scan in progress</b>
            <p>Fetching the public response and checking headers, cookies, and other passive signals.</p>
            <div className="progress-track"><span /></div>
          </div>
          <span className="progress-status"><i /> SCANNING</span>
        </section>
      )}

      {error && (
        <div className="notice">
          <AlertTriangle size={16} />
          <span>{error}</span>
          <button type="button" onClick={() => setError('')}>
            <X size={15} />
          </button>
        </div>
      )}

      {/* SIMPLE MODE (LOW FLOOR) */}
      {mode === 'simple' ? (
        <div style={{ display: 'grid', gap: 15, marginTop: 18 }}>
          <div className="panel" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 16 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
              <div className={`grade-badge ${posture.tone}`}>{posture.grade}</div>
              <div>
                <h2 style={{ margin: 0, fontSize: 18 }}>
                  {activeScan ? `Safety Score: ${posture.score} / 100 for ${activeScan.target}` : 'Ready to check your website'}
                </h2>
                <p style={{ margin: '4px 0 0', fontSize: 12.5, color: '#8ea2bc' }}>
                  {activeScan
                    ? `Found ${summary.total} improvement item(s). ${
                        (summary.critical || 0) + (summary.high || 0) > 0
                          ? 'Start with the High/Critical priorities below.'
                          : 'Mostly hardening recommendations remain.'
                      }`
                    : 'Enter your website URL above, tick the permission box, and click Check Website.'}
                </p>
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {activeScan?.id && (
                <>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={explaining}
                    onClick={onExplainActiveScan}
                  >
                    {explaining ? <RefreshCw size={14} className="spin" /> : <Sparkles size={14} />}
                    {explaining ? 'Explaining…' : 'Explain in Plain English'}
                  </button>
                  <a className="btn btn-outline" href={reportUrl(activeScan.id, 'pdf')} target="_blank" rel="noreferrer">
                    <Download size={14} /> Download PDF Report
                  </a>
                </>
              )}
            </div>
          </div>

          <div className="two-col">
            <section className="panel" style={{ marginTop: 0 }}>
              <div className="panel-head">
                <div>
                  <h3>Top things to fix first</h3>
                  <p>Plain-English priorities with direct lessons in the Vulnerability Lab</p>
                </div>
                <button type="button" className="text-button" onClick={() => onNavigate('findings')}>
                  All findings <ArrowUpRight size={14} />
                </button>
              </div>
              {findings.length === 0 ? (
                <div className="empty-state">
                  No findings loaded yet. Run a check above or browse past scans in History &amp; Reports.
                </div>
              ) : (
                <div style={{ display: 'grid', gap: 10 }}>
                  {findings.slice(0, 5).map((f, idx) => (
                    <div
                      key={f.id || idx}
                      className="panel"
                      style={{ marginTop: 0, padding: 13, background: '#09111d' }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                        <div>
                          <b style={{ fontSize: 13, color: '#e8f1fc' }}>{f.title}</b>
                          <div style={{ marginTop: 5 }}>
                            <span className={`pill ${f.assessment_status === 'potential_vulnerability' ? 'warn' : 'good'}`}>
                              {f.assessment_status === 'potential_vulnerability' ? 'Potential · unverified' : 'Observed · exploitability unverified'}
                            </span>
                          </div>
                        </div>
                        <SeverityBadge value={f.severity} />
                      </div>
                      <p style={{ margin: '6px 0 10px', fontSize: 12, color: '#9ab0c7', lineHeight: 1.5 }}>
                        {f.fix || f.detail}
                      </p>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => onStudyThreat(f.rule_id)}
                        >
                          <BookOpen size={12} /> Study Threat &amp; Proof
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => onSelectFinding(f)}
                        >
                          Details
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="panel" style={{ marginTop: 0 }}>
              <div className="panel-head">
                <div>
                  <h3>Beginner AI assistant &amp; recent checks</h3>
                  <p>Private local Ollama explanations + quick access to saved PDFs</p>
                </div>
                <Bot size={18} color="#7dd3fc" />
              </div>

              {activeScan?.ai_analysis ? (
                <pre className="code-box" style={{ maxHeight: 260, marginBottom: 14 }}>
                  {activeScan.ai_analysis}
                </pre>
              ) : (
                <div className="panel" style={{ marginTop: 0, marginBottom: 14, background: '#09121e' }}>
                  <p style={{ margin: 0, fontSize: 12.5, lineHeight: 1.6, color: '#9cb0c8' }}>
                    {aiStatus?.available
                      ? `Ollama (${activeModel || aiStatus.model}) is ready. Run a check and click "Explain in Plain English" for a step-by-step action plan.`
                      : 'Tip: You can study every threat in plain English inside the Vulnerability Lab without needing an AI model running.'}
                  </p>
                </div>
              )}

              <div className="nav-label" style={{ paddingLeft: 0 }}>RECENT CHECKS</div>
              {history.length === 0 ? (
                <div className="empty-state">No saved checks yet.</div>
              ) : (
                history.slice(0, 3).map((h) => (
                  <div
                    key={h.id}
                    className="history-row clickable"
                    style={{ cursor: 'pointer' }}
                    onClick={() => onLoadScan(h.id)}
                  >
                    <div className="history-icon">
                      <Clock3 size={14} />
                    </div>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <b style={{ fontSize: 12, display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {h.target}
                      </b>
                      <small style={{ fontSize: 10, color: '#7f8fa6' }}>
                        {new Date(h.created_at).toLocaleDateString()} · {h.summary?.total ?? 0} item(s)
                      </small>
                    </div>
                    <a
                      className="btn btn-outline btn-sm"
                      href={reportUrl(h.id, 'pdf')}
                      target="_blank"
                      rel="noreferrer"
                      onClick={(e) => e.stopPropagation()}
                    >
                      PDF
                    </a>
                  </div>
                ))
              )}
            </section>
          </div>
        </div>
      ) : (
        /* ADVANCED MODE (HIGH CEILING) */
        <>
          <div className="section-head">
            <div>
              <h2>Security overview</h2>
              <p>{activeScan ? `Active assessment: ${activeScan.target}` : 'Deep telemetry across Website, Software ZIP, Lab & CVE modules'}</p>
            </div>
            <span className="updated">
              <span /> LIVE TELEMETRY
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
                  <p>Inspect evidence, map CWE/CVE context, or request Ollama second opinions</p>
                </div>
                <button type="button" className="text-button" onClick={() => onNavigate('findings')}>
                  Findings &amp; CVE <ArrowUpRight size={14} />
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
                        {f.rule_id} · {f.category} · {f.asset}
                        {f.line_number ? `:${f.line_number}` : ''}
                      </small>
                    </div>
                    <SeverityBadge value={f.severity} />
                    <ArrowUpRight size={15} color="#7587a0" />
                  </div>
                ))}
                {findings.length === 0 && (
                  <div className="empty-state">No findings in this assessment. Run a Website, ZIP, or Code scan to inspect results.</div>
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
                <span>Deterministic passive &amp; static checks only. Verify findings manually.</span>
              </div>
            </section>
          </div>

          <div className="two-col" style={{ marginTop: 15 }}>
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h3>SQLite assessment history</h3>
                  <p>Recent persisted Website, ZIP &amp; Lab scans</p>
                </div>
                <button type="button" className="text-button" onClick={() => onNavigate('history')}>
                  History &amp; Reports <ArrowUpRight size={14} />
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
                  <p>Private, loopback-only technical explanations &amp; remediation</p>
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
                Generate evidence-grounded CWE/protocol analysis for the active scan or probe Hugging Face model safety and system RAM/VRAM compatibility.
              </p>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!activeScan?.id || explaining}
                  onClick={onExplainActiveScan}
                >
                  {explaining ? <RefreshCw size={14} className="spin" /> : <Sparkles size={14} />}
                  {explaining ? 'Analyzing…' : 'Technical AI Analysis'}
                </button>
                <button type="button" className="btn btn-outline" onClick={() => onNavigate('ai')}>
                  <Cpu size={14} /> AI &amp; HF Hub
                </button>
              </div>
              {activeScan?.ai_analysis && (
                <pre className="code-box" style={{ marginTop: 12, maxHeight: 190 }}>
                  {activeScan.ai_analysis}
                </pre>
              )}
            </section>
          </div>
        </>
      )}
    </>
  );
}
