import React, { useState } from 'react';
import { Check, CircleHelp, Settings, ShieldCheck } from 'lucide-react';

export function SettingsView({
  ollamaUrl,
  setOllamaUrl,
  activeModel,
  setActiveModel,
  includeOsintDefault,
  setIncludeOsintDefault,
  onSave,
}) {
  const [draftUrl, setDraftUrl] = useState(ollamaUrl);
  const [draftModel, setDraftModel] = useState(activeModel);
  const [saved, setSaved] = useState(false);

  function submit(e) {
    e.preventDefault();
    setOllamaUrl(draftUrl.trim() || 'http://127.0.0.1:11434');
    setActiveModel(draftModel.trim());
    onSave?.(draftUrl.trim() || 'http://127.0.0.1:11434');
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> WORKSPACE CONFIGURATION
          </div>
          <h1>Settings</h1>
          <p>Configure your loopback Ollama endpoint, active model tag, and default Web Check OSINT options.</p>
        </div>
      </div>

      <form className="panel" style={{ maxWidth: 720 }} onSubmit={submit}>
        <div className="panel-head">
          <div>
            <h3>Local engine & scanner preferences</h3>
            <p>All AI requests are strictly restricted to loopback addresses by backend validation</p>
          </div>
          <Settings size={17} color="#7dd3fc" />
        </div>

        <div style={{ display: 'grid', gap: 14 }}>
          <div>
            <label style={{ fontSize: 11, color: '#8496ae', display: 'block', marginBottom: 5 }}>
              Ollama Loopback Endpoint
            </label>
            <input
              className="input mono"
              value={draftUrl}
              onChange={(e) => setDraftUrl(e.target.value)}
              placeholder="http://127.0.0.1:11434"
            />
          </div>

          <div>
            <label style={{ fontSize: 11, color: '#8496ae', display: 'block', marginBottom: 5 }}>
              Preferred Ollama Model Tag
            </label>
            <input
              className="input mono"
              value={draftModel}
              onChange={(e) => setDraftModel(e.target.value)}
              placeholder="llama3.2:3b or qwen2.5-coder:3b"
            />
          </div>

          <label className="authorization">
            <input
              type="checkbox"
              checked={includeOsintDefault}
              onChange={(e) => setIncludeOsintDefault(e.target.checked)}
            />
            Enable external OSINT enrichment (RDAP WHOIS, crt.sh Certificate Transparency, and DoH DNS) by default on website scans
          </label>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginTop: 18 }}>
          <button type="submit" className="btn btn-scan">
            Save settings
          </button>
          {saved && (
            <span style={{ color: '#5ee0b4', fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              <Check size={14} /> Saved locally
            </span>
          )}
        </div>
      </form>
    </div>
  );
}

export function HelpDocsView() {
  const stack = [
    ['Frontend', 'React 19 + Vite', 'Unified security operations dashboard'],
    ['UI', 'Lucide React', 'Icons and risk distribution visualizations'],
    ['Backend', 'Python + FastAPI', 'Website, ZIP, Lab, AI & Report REST API'],
    ['Database', 'SQLite', 'Persistent scan history and normalized findings register'],
    ['HTTP', 'HTTPX', 'Async SSRF-guarded website requests, OSINT, HF Hub & Ollama'],
    ['Validation', 'Pydantic', 'Strict validation for scan inputs, AI requests & findings'],
    ['AI', 'Ollama', 'Local defensive explanations, fixes & structured JSON hypotheses'],
    ['Reports', 'ReportLab PDF', 'Multi-page PDF export alongside JSON & Markdown'],
    ['Testing', 'Pytest', 'Automated backend validation, scanner, DB & PDF tests'],
  ];

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> ARCHITECTURE & SAFETY SCOPE
          </div>
          <h1>Unified platform documentation</h1>
          <p>How Web Check, Hackend_26, VulnAI, and Hackend_2026 combine into one defensive security stack.</p>
        </div>
      </div>

      <div className="two-col">
        <div className="panel">
          <div className="panel-head">
            <div>
              <h3>Unified technology stack</h3>
              <p>Single-backend, single-dashboard architecture</p>
            </div>
            <CircleHelp size={17} color="#7dd3fc" />
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Layer</th>
                  <th>Technology</th>
                  <th>Purpose</th>
                </tr>
              </thead>
              <tbody>
                {stack.map(([layer, tech, purpose]) => (
                  <tr key={layer}>
                    <td><b>{layer}</b></td>
                    <td className="mono" style={{ color: '#7dd3fc' }}>{tech}</td>
                    <td style={{ color: '#9cb0c9' }}>{purpose}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel">
          <div className="panel-head">
            <div>
              <h3>Safety boundaries & merged modules</h3>
              <p>Authorized defensive security assessment only</p>
            </div>
            <ShieldCheck size={17} color="#34d399" />
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 10, fontSize: 12.5, lineHeight: 1.55, color: '#bfd0e6' }}>
            <li><b>Web Check Intelligence:</b> Passive HTTP headers, CSP audit, HSTS preload, 30+ WAF signatures, per-cookie flags, TLS certificate inspection, DNS/DNSSEC/CAA, MX/SPF/DMARC, mixed content, SRI, security.txt, and optional RDAP WHOIS + crt.sh CT subdomains.</li>
            <li><b>SSRF Protection:</b> All website targets and redirect hops are resolved and validated to permit public global IP addresses only; private/loopback targets are blocked.</li>
            <li><b>Software ZIP Scanner (Hackend_26):</b> Bounded in-memory inspection (20 MB, 500 files, 1 MB/file) detecting secrets, private keys, unsafe deserialization, and manifests without extracting or executing code.</li>
            <li><b>Vulnerability Lab & AI Control Center (VulnAI):</b> Seeded educational lab samples, deterministic static rules, structured JSON AI hypotheses, and live Hugging Face GGUF model discovery.</li>
          </ul>
        </div>
      </div>
    </div>
  );
}
