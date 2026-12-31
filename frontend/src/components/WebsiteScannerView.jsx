import React, { useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  Check,
  Download,
  FileText,
  Globe2,
  Lock,
  Mail,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { reportUrl } from '../api';
import { SeverityBadge } from './SeverityBadge';

export function WebsiteScannerView({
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
  scan,
  onSelectFinding,
  onStudyThreat,
  onExplainScan,
  explaining,
}) {
  const [intelTab, setIntelTab] = useState('security');
  const intel = scan?.scan_type === 'website' ? scan.intelligence || {} : null;
  const findings = scan?.scan_type === 'website' ? scan.findings || [] : [];

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> {mode === 'simple' ? 'PLAIN-ENGLISH WEBSITE CHECKUP' : 'WEB CHECK PASSIVE INTELLIGENCE'}
          </div>
          <h1>Website security scanner</h1>
          <p>
            {mode === 'simple'
              ? 'Check HTTPS, security headers, cookies, CORS, mixed content, and public information disclosure.'
              : 'Inspect HTTP headers, CSP directives, HSTS preload, cookies, WAF signatures, TLS certificates, DNS/DNSSEC, Email posture, privacy, and optional RDAP/CT OSINT.'}
          </p>
        </div>
        {scan?.id && scan.scan_type === 'website' && (
          <div className="heading-actions">
            <button type="button" className="btn btn-primary" disabled={explaining} onClick={onExplainScan}>
              {explaining ? <RefreshCw size={14} className="spin" /> : <Sparkles size={14} />}
              {explaining ? 'Analyzing…' : mode === 'simple' ? 'Explain Simply' : 'Explain with Ollama'}
            </button>
            <a className="btn btn-outline" href={reportUrl(scan.id, 'pdf')} target="_blank" rel="noreferrer">
              <Download size={14} /> PDF
            </a>
            {mode === 'advanced' && (
              <a className="btn btn-ghost" href={reportUrl(scan.id, 'json')} target="_blank" rel="noreferrer">
                <FileText size={14} /> JSON
              </a>
            )}
          </div>
        )}
      </div>

      <form className="scan-bar" onSubmit={onRunScan}>
        <div className="scan-icon">
          <Globe2 size={20} />
        </div>
        <div className="scan-input-wrap">
          <label htmlFor="website-target-input">WEBSITE URL TO ASSESS</label>
          <input
            id="website-target-input"
            type="url"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://example.com"
            autoComplete="url"
            required
          />
          <div className="scan-options-row">
            <label className="authorization">
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
              I own this target or have explicit authorization to assess it.
            </label>
            {mode === 'advanced' && (
              <label className="authorization">
                <input type="checkbox" checked={includeOsint} onChange={(e) => setIncludeOsint(e.target.checked)} />
                Enable external OSINT (RDAP WHOIS, crt.sh subdomains &amp; DoH DNS)
              </label>
            )}
          </div>
        </div>
        <button type="submit" className="btn btn-scan" disabled={busy || !authorized}>
          {busy ? <RefreshCw className="spin" size={16} /> : <Search size={16} />}
          {busy ? 'Scanning…' : mode === 'simple' ? 'Check site' : 'Run assessment'}
        </button>
      </form>

      {error && (
        <div className="notice">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      {!intel ? (
        <div className="panel" style={{ marginTop: 15 }}>
          <div className="empty-state">
            Run a website check above to inspect security posture, threats, and fixes.
          </div>
        </div>
      ) : mode === 'simple' ? (
        /* SIMPLE MODE: Beginner-friendly 5-pillar card + plain-English findings */
        <div style={{ display: 'grid', gap: 15, marginTop: 15 }}>
          <div className="panel">
            <div className="panel-head">
              <div>
                <h3>Website safety checkup for {scan.target}</h3>
                <p>Easy-to-read summary of your website&apos;s main defenses</p>
              </div>
              <span className="pill good">HTTP {scan.status_code}</span>
            </div>
            <div className="intel-checks">
              {[
                ['HTTPS Lock', scan.checks?.https, 'Encrypts traffic between visitors and your server'],
                ['Script Shield (CSP)', scan.checks?.csp, 'Helps block injected scripts'],
                ['HTTPS Reminder (HSTS)', scan.checks?.hsts, 'Tells browsers never to downgrade to HTTP'],
                ['Frame Shield', scan.checks?.x_frame, 'Stops invisible clickjacking frames'],
                [
                  'Cookie settings',
                  (intel.cookies?.items || []).every((cookie) => !(cookie.missing_flags || []).length),
                  `${intel.cookies?.count || 0} cookie(s) observed; checks Secure, HttpOnly, and SameSite`,
                ],
                [
                  'CORS policy',
                  !intel.cors_policy?.wildcard_origin,
                  intel.cors_policy?.allow_origin
                    ? `Access-Control-Allow-Origin: ${intel.cors_policy.allow_origin}`
                    : 'No cross-origin allow policy observed (same-origin default)',
                ],
                [
                  'Mixed content',
                  !intel.collection_error && !(intel.mixed_content?.total > 0),
                  intel.collection_error
                    ? 'Mixed-content enrichment was unavailable for this scan'
                    : `${intel.mixed_content?.total || 0} HTTP resource or form reference(s) observed`,
                ],
                [
                  'Information disclosure',
                  !findings.some((finding) => finding.category === 'Information Disclosure'),
                  'Checks common server and framework response headers',
                ],
              ].map(([label, ok, hint]) => (
                <div key={label} title={hint}>
                  <span className={ok ? 'check-good' : 'check-bad'}>{ok ? '✓' : '!'}</span>
                  <b>{label}</b>
                  <small>{ok ? 'Protected' : 'Needs attention'}</small>
                </div>
              ))}
            </div>
          </div>

          <div className="panel">
            <div className="panel-head">
              <div>
                <h3>What we found ({findings.length})</h3>
                <p>Open a finding for evidence, plain-language risk, safe configuration examples, documentation, and verification.</p>
              </div>
            </div>
            {findings.length === 0 ? (
              <div className="empty-state">
                <Check size={18} /> No issues found by our passive safety checks.
              </div>
            ) : (
              <div style={{ display: 'grid', gap: 10 }}>
                {findings.map((f, idx) => (
                  <div key={f.id || idx} className="panel" style={{ marginTop: 0, padding: 13, background: '#09111d' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, alignItems: 'flex-start' }}>
                      <b style={{ fontSize: 13, color: '#e9f2fc' }}>{f.title}</b>
                      <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                        <span className={`pill ${f.assessment_status === 'potential_vulnerability' ? 'warn' : 'good'}`}>
                          {f.assessment_status === 'potential_vulnerability' ? 'Potential · unverified' : 'Observed · exploitability unverified'}
                        </span>
                        <SeverityBadge value={f.severity} />
                      </div>
                    </div>
                    <p style={{ margin: '6px 0', fontSize: 11, color: '#8496ae' }}>
                      {f.assessment_status === 'potential_vulnerability'
                        ? 'A static pattern match requires manual validation before it can be treated as a vulnerability.'
                        : 'The reported configuration was observed; exploitability is not established by this passive scan.'}
                    </p>
                    <p style={{ margin: '6px 0 10px', fontSize: 12, color: '#9ab0c7', lineHeight: 1.55 }}>
                      <b>What to do:</b> {f.fix}
                    </p>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => onStudyThreat(f.rule_id)}>
                        <BookOpen size={12} /> Study Threat &amp; Proof
                      </button>
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => onSelectFinding(f)}>
                        Inspect details
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {scan?.ai_analysis && (
            <div className="panel">
              <div className="panel-head">
                <div>
                  <h3>Plain-English AI Explanation ({scan.ai_model})</h3>
                  <p>Generated locally by Ollama</p>
                </div>
              </div>
              <pre className="code-box">{scan.ai_analysis}</pre>
            </div>
          )}
        </div>
      ) : (
        /* ADVANCED MODE: Full Web Check 5-tab workbench */
        <>
          <div className="panel" style={{ marginTop: 15 }}>
            <div className="tab-bar">
              {[
                ['security', 'Security & Headers', Shield],
                ['tls', 'TLS & Transport', Lock],
                ['dns', 'DNS & Email', Mail],
                ['surface', 'Surface, Privacy & OSINT', Server],
                ['raw', 'Raw Modules JSON', FileText],
              ].map(([id, label, Icon]) => (
                <button
                  key={id}
                  type="button"
                  className={`tab-btn ${intelTab === id ? 'active' : ''}`}
                  onClick={() => setIntelTab(id)}
                >
                  <Icon size={14} /> {label}
                </button>
              ))}
            </div>

            {intelTab === 'security' && (
              <div style={{ display: 'grid', gap: 16 }}>
                <div className="intel-grid">
                  <div className="intel-item">
                    <span>WAF / EDGE FIREWALL</span>
                    <b>{intel.firewall?.has_waf ? intel.firewall.detected.join(', ') : 'None fingerprinted'}</b>
                  </div>
                  <div className="intel-item">
                    <span>HSTS PRELOAD STATUS</span>
                    <b>{intel.security_headers?.hsts?.preload_compatible ? 'Preload Ready' : 'Not Preload Ready'}</b>
                  </div>
                  <div className="intel-item">
                    <span>COOKIES INSPECTED</span>
                    <b>{intel.cookies?.count ?? 0} Set-Cookie header(s)</b>
                  </div>
                  <div className="intel-item">
                    <span>CSP FRAME-ANCESTORS</span>
                    <b>{intel.security_headers?.has_frame_ancestors ? 'Configured' : 'Not present'}</b>
                  </div>
                </div>

                <div className="two-col">
                  <div className="panel" style={{ background: '#09111d', marginTop: 0 }}>
                    <div className="panel-head">
                      <div>
                        <h3>Security headers matrix</h3>
                        <p>10 Web Check HTTP security header checks</p>
                      </div>
                    </div>
                    <div style={{ display: 'grid', gap: 6 }}>
                      {Object.entries(intel.security_headers?.matrix || {}).map(([hdr, ok]) => (
                        <div
                          key={hdr}
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            padding: '6px 0',
                            borderBottom: '1px solid #172437',
                            fontSize: 12,
                          }}
                        >
                          <span className="mono">{hdr}</span>
                          <span className={`pill ${ok ? 'good' : 'warn'}`}>{ok ? 'Present' : 'Missing'}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="panel" style={{ background: '#09111d', marginTop: 0 }}>
                    <div className="panel-head">
                      <div>
                        <h3>Cookie security &amp; HSTS detail</h3>
                        <p>{intel.security_headers?.hsts?.verdict}</p>
                      </div>
                    </div>
                    {(intel.cookies?.items || []).length === 0 ? (
                      <div className="empty-state">No Set-Cookie headers observed on initial response.</div>
                    ) : (
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Cookie</th>
                              <th>Secure</th>
                              <th>HttpOnly</th>
                              <th>SameSite</th>
                            </tr>
                          </thead>
                          <tbody>
                            {intel.cookies.items.map((c, idx) => (
                              <tr key={idx}>
                                <td className="mono">{c.name}</td>
                                <td>{c.secure ? 'Yes' : 'No'}</td>
                                <td>{c.httponly ? 'Yes' : 'No'}</td>
                                <td>{c.samesite || 'Missing'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {intelTab === 'tls' && (
              <div className="two-col">
                <div className="panel" style={{ background: '#09111d', marginTop: 0 }}>
                  <div className="panel-head">
                    <div>
                      <h3>TLS certificate &amp; handshake</h3>
                      <p>Peer certificate inspection via Python SSL</p>
                    </div>
                  </div>
                  <pre className="code-box">{JSON.stringify(intel.ssl_certificate || {}, null, 2)}</pre>
                </div>
                <div className="panel" style={{ background: '#09111d', marginTop: 0 }}>
                  <div className="panel-head">
                    <div>
                      <h3>HTTP &amp; redirect chain</h3>
                      <p>Recorded hop-by-hop with SSRF validation</p>
                    </div>
                  </div>
                  <pre className="code-box">
                    {JSON.stringify({ http_details: intel.http_details, redirect_chain: intel.redirect_chain }, null, 2)}
                  </pre>
                </div>
              </div>
            )}

            {intelTab === 'dns' && (
              <div className="two-col">
                <div className="panel" style={{ background: '#09111d', marginTop: 0 }}>
                  <div className="panel-head">
                    <div>
                      <h3>DNS, DNSSEC &amp; CAA</h3>
                      <p>Engine: {intel.dns_records?.engine || 'standard'}</p>
                    </div>
                  </div>
                  <pre className="code-box">
                    {JSON.stringify({ ip_info: intel.ip_info, dns_security: intel.dns_security, dns_records: intel.dns_records }, null, 2)}
                  </pre>
                </div>
                <div className="panel" style={{ background: '#09111d', marginTop: 0 }}>
                  <div className="panel-head">
                    <div>
                      <h3>Email posture (MX / SPF / DMARC)</h3>
                      <p>Providers: {(intel.email_security?.mail_providers || []).map((p) => p.provider).join(', ') || 'None detected'}</p>
                    </div>
                  </div>
                  <pre className="code-box">{JSON.stringify(intel.email_security || {}, null, 2)}</pre>
                </div>
              </div>
            )}

            {intelTab === 'surface' && (
              <div className="two-col">
                <div className="panel" style={{ background: '#09111d', marginTop: 0 }}>
                  <div className="panel-head">
                    <div>
                      <h3>Technology &amp; privacy signals</h3>
                      <p>Tech stack, third-party trackers, mixed content, and SRI checks</p>
                    </div>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 10 }}>
                    {(intel.tech_stack || []).length ? (
                      intel.tech_stack.map((t) => <span key={t} className="pill good">{t}</span>)
                    ) : (
                      <span className="pill">No common frontend/server signature matched</span>
                    )}
                  </div>
                  <pre className="code-box">
                    {JSON.stringify(
                      {
                        trackers: intel.trackers,
                        mixed_content: intel.mixed_content,
                        external_scripts_without_sri: intel.external_scripts_without_sri,
                        missing_crossorigin_sri: intel.missing_crossorigin_sri,
                      },
                      null,
                      2,
                    )}
                  </pre>
                </div>
                <div className="panel" style={{ background: '#09111d', marginTop: 0 }}>
                  <div className="panel-head">
                    <div>
                      <h3>Surface, SEO &amp; OSINT</h3>
                      <p>security.txt, robots.txt, sitemap, RDAP WHOIS &amp; CT subdomains</p>
                    </div>
                  </div>
                  <pre className="code-box">
                    {JSON.stringify(
                      {
                        page_metadata: intel.page_metadata,
                        security_txt: intel.security_txt,
                        crawl_rules_status: intel.crawl_rules?.status,
                        sitemap_count: intel.sitemap?.urls?.length || 0,
                        linked_pages_count: intel.linked_pages?.length || 0,
                        osint: intel.osint,
                      },
                      null,
                      2,
                    )}
                  </pre>
                </div>
              </div>
            )}

            {intelTab === 'raw' && <pre className="code-box" style={{ maxHeight: 480 }}>{JSON.stringify(intel, null, 2)}</pre>}
          </div>

          <div className="panel" style={{ marginTop: 15 }}>
            <div className="panel-head">
              <div>
                <h3>Website security findings ({findings.length})</h3>
                <p>Click any finding to inspect evidence, study its threat proof, or ask Ollama</p>
              </div>
            </div>
            {findings.length === 0 ? (
              <div className="empty-state">
                <Check size={18} /> No issues matched the passive checks.
              </div>
            ) : (
              findings.map((f, idx) => (
                <div className="finding-row clickable" key={f.id || idx} onClick={() => onSelectFinding(f)}>
                  <div className={`finding-symbol ${(f.severity || 'info').toLowerCase()}`}>
                    <ShieldAlert size={16} />
                  </div>
                  <div className="finding-main">
                    <b>{f.title}</b>
                    <small>
                      <span className={`pill ${f.assessment_status === 'potential_vulnerability' ? 'warn' : 'good'}`}>
                        {f.assessment_status === 'potential_vulnerability' ? 'Potential · unverified' : 'Observed · exploitability unverified'}
                      </span>
                      {' '}{f.rule_id} · {f.category} · {f.asset}
                    </small>
                  </div>
                  <SeverityBadge value={f.severity} />
                </div>
              ))
            )}
          </div>

          {scan?.ai_analysis && (
            <div className="panel" style={{ marginTop: 15 }}>
              <div className="panel-head">
                <div>
                  <h3>Local Ollama AI Explanation ({scan.ai_model})</h3>
                  <p>Evidence-grounded remediation guidance</p>
                </div>
              </div>
              <pre className="code-box">{scan.ai_analysis}</pre>
            </div>
          )}
        </>
      )}
    </div>
  );
}
