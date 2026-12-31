import React, { useState } from 'react';
import { Check, CircleHelp, Settings, ShieldCheck } from 'lucide-react';

export function SettingsView({
  mode,
  setMode,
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
          <p>Switch between Simple (Low Floor) and Advanced (High Ceiling) mode, and configure your local Ollama endpoint.</p>
        </div>
      </div>

      <form className="panel" style={{ maxWidth: 740 }} onSubmit={submit}>
        <div className="panel-head">
          <div>
            <h3>Experience level &amp; local engine preferences</h3>
            <p>All AI requests are strictly restricted to loopback addresses by backend validation</p>
          </div>
          <Settings size={17} color="#7dd3fc" />
        </div>

        <div style={{ display: 'grid', gap: 14 }}>
          <div>
            <label style={{ fontSize: 11, color: '#8496ae', display: 'block', marginBottom: 6 }}>
              Workspace Mode (Low Floor / High Ceiling)
            </label>
            <div className="mode-switch" style={{ maxWidth: 320 }}>
              <button
                type="button"
                className={mode === 'simple' ? 'active-simple' : ''}
                onClick={() => setMode('simple')}
              >
                Simple (Beginner)
              </button>
              <button
                type="button"
                className={mode === 'advanced' ? 'active-advanced' : ''}
                onClick={() => setMode('advanced')}
              >
                Advanced (Pro)
              </button>
            </div>
          </div>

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
    ['Frontend', 'React 19 + Vite', 'Low-floor/High-ceiling security dashboard'],
    ['UI', 'Lucide React', 'Icons and SVG severity visualizations'],
    ['Backend', 'Python + FastAPI', 'Website, ZIP, Threat Lab, CVE & AI REST API'],
    ['Database', 'SQLite', 'Scan history, findings register & custom threats'],
    ['HTTP', 'HTTPX', 'SSRF-guarded site checks, NVD/OSV CVE, HF Hub & Ollama'],
    ['Validation', 'Pydantic', 'Strict validation for scan inputs, CVEs & AI requests'],
    ['AI', 'Ollama', 'Simple or technical explanations & structured JSON review'],
    ['Reports', 'ReportLab', 'Multi-page PDF export alongside Markdown & JSON'],
    ['Testing', 'Pytest', 'Automated backend validation, scanner, CVE & PDF tests'],
  ];

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> ARCHITECTURE &amp; LEARNING GUIDE
          </div>
          <h1>Platform Guide &amp; Stack</h1>
          <p>How Simple vs. Advanced mode, the Threat Study Lab, combined History &amp; Reports, HF Safety Checks, and CVE Intelligence work.</p>
        </div>
      </div>

      <div className="two-col">
        <div className="panel" style={{ marginTop: 0 }}>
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

        <div className="panel" style={{ marginTop: 0 }}>
          <div className="panel-head">
            <div>
              <h3>Key design highlights</h3>
              <p>Built for beginners and security professionals alike</p>
            </div>
            <ShieldCheck size={17} color="#34d399" />
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 10, fontSize: 12.5, lineHeight: 1.55, color: '#bfd0e6' }}>
            <li><b>Low Floor / High Ceiling Mode:</b> Toggle <b>Simple</b> for plain-English safety scores, guided fixes, and beginner AI summaries, or <b>Advanced</b> for full Web Check header/TLS/DNS/OSINT modules, custom code inspection, and CWE/CVE telemetry.</li>
            <li><b>Vulnerability Lab (Threat Study):</b> Explains website threats in everyday English with Threat Name, Description, harmless Threat Proof, and Copyable Fix, plus an expandable SQLite catalog for adding new common threats.</li>
            <li><b>Combined History &amp; Reports:</b> Browse past runs on the left and instantly preview/download PDF, Markdown, or JSON reports on the right.</li>
            <li><b>HF Safety &amp; PC Fit:</b> Flags pickle execution risk (<code>.bin</code>/<code>.pt</code> vs GGUF/Safetensors), custom <code>.py</code> files, and compares model memory needs against your live RAM/VRAM.</li>
            <li><b>CVE Intelligence:</b> Maps findings to CWE/OWASP classes and runs live NIST NVD CVE 2.0 and OSV.dev dependency checks on demand.</li>
          </ul>
        </div>
      </div>
    </div>
  );
}
