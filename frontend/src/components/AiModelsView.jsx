import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  ExternalLink,
  Globe,
  HardDrive,
  Lock,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  X,
  Zap,
} from 'lucide-react';
import {
  fetchHfModelDetail,
  fetchHfModels,
  fetchSystemCompatibility,
  runAiChat,
  testLocalProvider,
} from '../api';

function formatCompact(n) {
  if (!n || Number.isNaN(Number(n))) return '0';
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function compatibilityPillClass(status) {
  if (status === 'Supported') return 'good';
  if (status === 'Tight Fit') return 'warn';
  if (status === 'Not Supported') return 'bad';
  return '';
}

function safetyPillClass(riskLevel) {
  if (riskLevel === 'Low') return 'good';
  if (riskLevel === 'Medium') return 'warn';
  if (riskLevel === 'High') return 'bad';
  return '';
}

export function AiModelsView({
  mode,
  aiStatus,
  activeModel,
  setActiveModel,
  ollamaUrl,
  onRefreshAi,
}) {
  const [subTab, setSubTab] = useState('hf');
  const [systemSpecs, setSystemSpecs] = useState(null);
  const [providerType, setProviderType] = useState('ollama');
  const [probeUrl, setProbeUrl] = useState(ollamaUrl || 'http://127.0.0.1:11434');
  const [probeResult, setProbeResult] = useState(null);
  const [testPrompt, setTestPrompt] = useState('Reply exactly: Hackend local AI connected.');
  const [chatRes, setChatRes] = useState(null);
  const [busy, setBusy] = useState('');

  // Hugging Face Explorer + Safety + System Compatibility state
  const [hfQuery, setHfQuery] = useState('qwen2.5-coder');
  const [hfAuthor, setHfAuthor] = useState('');
  const [hfSort, setHfSort] = useState('downloads');
  const [hfGguf, setHfGguf] = useState(true);
  const [hfCap, setHfCap] = useState('all');
  const [onlySupported, setOnlySupported] = useState(false);
  const [onlySafeFormat, setOnlySafeFormat] = useState(false);
  const [hfModels, setHfModels] = useState([]);
  const [hfError, setHfError] = useState('');
  const [hfLoading, setHfLoading] = useState(false);
  const [hfModal, setHfModal] = useState(null);
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    fetchSystemCompatibility()
      .then((d) => setSystemSpecs(d.system || null))
      .catch(() => {});
  }, []);

  async function loadHf(overrides = {}) {
    setHfLoading(true);
    setHfError('');
    try {
      const data = await fetchHfModels({
        search: overrides.search ?? hfQuery,
        author: overrides.author ?? hfAuthor,
        sort: overrides.sort ?? hfSort,
        gguf: overrides.gguf ?? hfGguf,
      });
      setHfModels(data.models || []);
      if (data.system) setSystemSpecs(data.system);
    } catch (e) {
      setHfError(e.message || 'Unable to query Hugging Face Hub');
    } finally {
      setHfLoading(false);
    }
  }

  useEffect(() => {
    if (subTab === 'hf' && hfModels.length === 0 && !hfLoading) {
      loadHf();
    }
  }, [subTab]);

  async function handleProbeProvider() {
    setBusy('probe');
    try {
      const res = await testLocalProvider({
        provider_type: providerType,
        base_url: probeUrl,
      });
      setProbeResult(res);
      if (providerType === 'ollama' && res.connected) {
        onRefreshAi?.();
      }
    } catch (e) {
      setProbeResult({ connected: false, error: e.message, models: [] });
    } finally {
      setBusy('');
    }
  }

  async function handleTestInference() {
    const modelToUse = activeModel || aiStatus?.models?.[0]?.name || 'llama3.2:3b';
    setBusy('chat');
    setChatRes(null);
    try {
      const res = await runAiChat({
        provider_type: providerType,
        base_url: probeUrl,
        model_id: modelToUse,
        messages: [{ role: 'user', content: testPrompt }],
      });
      setChatRes(res);
    } catch (e) {
      setChatRes({ ok: false, error: e.message || 'Inference failed' });
    } finally {
      setBusy('');
    }
  }

  async function openHfDetail(model) {
    setHfModal({ summary: model, detail: null, loading: true, approved: false, error: '' });
    try {
      const res = await fetchHfModelDetail(model.id);
      if (res.system) setSystemSpecs(res.system);
      setHfModal((prev) => (prev ? { ...prev, loading: false, detail: res.model } : null));
    } catch (e) {
      setHfModal((prev) => (prev ? { ...prev, loading: false, error: e.message } : null));
    }
  }

  function copyText(text, key) {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1600);
  }

  const displayedHf = hfModels.filter((m) => {
    if (hfCap === 'code' && !m.is_code_focused) return false;
    if (hfCap === 'security' && !m.is_security_focused) return false;
    if (onlySupported && m.system_compatibility?.supported !== true) return false;
    if (onlySafeFormat && m.safety_audit?.risk_level === 'High') return false;
    return true;
  });

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> LOCAL AI CONTROL · HF SAFETY &amp; SYSTEM COMPATIBILITY
          </div>
          <h1>AI Models &amp; Hugging Face Explorer</h1>
          <p>
            {mode === 'simple'
              ? 'Check which Hugging Face AI models are safe (no pickle code execution) and fit your computer’s RAM before pulling with Ollama.'
              : 'Loopback AI provider probing, live inference latency telemetry, static weight-safety audits, and host RAM/VRAM compatibility matching.'}
          </p>
        </div>
        <div className="tab-bar" style={{ marginBottom: 0, borderBottom: 0, paddingBottom: 0 }}>
          <button
            type="button"
            className={`tab-btn ${subTab === 'hf' ? 'active' : ''}`}
            onClick={() => setSubTab('hf')}
          >
            <Globe size={14} /> HF Safety &amp; Compatibility
          </button>
          <button
            type="button"
            className={`tab-btn ${subTab === 'local' ? 'active' : ''}`}
            onClick={() => setSubTab('local')}
          >
            <Cpu size={14} /> Local Ollama Engine
          </button>
        </div>
      </div>

      {/* Live Host Hardware Compatibility Banner */}
      {systemSpecs && (
        <div className="panel" style={{ marginBottom: 15, padding: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, marginBottom: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <HardDrive size={16} color="#7dd3fc" />
              <b style={{ fontSize: 13 }}>Detected System Hardware Profile</b>
              <span style={{ fontSize: 11, color: '#8496ae' }}>Used to flag which Hugging Face models your machine can run</span>
            </div>
            <span className="pill good">Live Hardware Check</span>
          </div>
          <div className="intel-grid">
            <div className="intel-item">
              <span>SYSTEM RAM (TOTAL / FREE)</span>
              <b>
                {systemSpecs.ram_total_gb ?? '—'} GB total · {systemSpecs.ram_available_gb ?? '—'} GB free
              </b>
            </div>
            <div className="intel-item">
              <span>CPU &amp; OS</span>
              <b>{systemSpecs.cpu_cores} cores · {systemSpecs.os}</b>
            </div>
            <div className="intel-item">
              <span>GPU ACCELERATION</span>
              <b>{systemSpecs.gpu_name ? `${systemSpecs.gpu_name} (${systemSpecs.gpu_vram_gb} GB)` : 'CPU / Shared RAM'}</b>
            </div>
            <div className="intel-item">
              <span>DISK FREE</span>
              <b>{systemSpecs.disk_free_gb ?? '—'} GB available</b>
            </div>
          </div>
        </div>
      )}

      {subTab === 'local' ? (
        <div className="two-col">
          <div className="panel" style={{ marginTop: 0 }}>
            <div className="panel-head">
              <div>
                <h3>Local Ollama status &amp; model selection</h3>
                <p>Endpoint: {aiStatus?.base_url || ollamaUrl}</p>
              </div>
              <button type="button" className="btn btn-ghost btn-sm" onClick={onRefreshAi}>
                <RefreshCw size={13} /> Refresh
              </button>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
              <span className={`pulse-dot ${aiStatus?.available ? '' : 'off'}`} />
              <b>{aiStatus?.available ? 'Ollama Online' : 'Ollama Offline'}</b>
              <span className="pill" style={{ marginLeft: 'auto' }}>
                {(aiStatus?.models || []).length} installed
              </span>
            </div>

            <label style={{ fontSize: 11, color: '#8496ae', display: 'block', marginBottom: 6 }}>
              Active Analysis Model
            </label>
            <select
              className="select"
              value={activeModel || aiStatus?.model || ''}
              onChange={(e) => setActiveModel(e.target.value)}
            >
              {!(aiStatus?.models || []).length && (
                <option value={activeModel || 'llama3.2:3b'}>{activeModel || 'llama3.2:3b (offline)'}</option>
              )}
              {(aiStatus?.models || []).map((m) => (
                <option key={m.name} value={m.name}>
                  {m.name} {m.parameter_size ? `(${m.parameter_size})` : ''}
                </option>
              ))}
            </select>

            {(aiStatus?.models || []).length > 0 && (
              <div className="table-wrap" style={{ marginTop: 12 }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Model</th>
                      <th>Params</th>
                      <th>Quant</th>
                      <th>Size</th>
                    </tr>
                  </thead>
                  <tbody>
                    {aiStatus.models.map((m) => (
                      <tr key={m.name} className="hoverable" onClick={() => setActiveModel(m.name)}>
                        <td className="mono">{m.name}</td>
                        <td>{m.parameter_size || '—'}</td>
                        <td>{m.quantization_level || '—'}</td>
                        <td>{m.size_bytes ? `${(m.size_bytes / 1e9).toFixed(1)} GB` : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="panel" style={{ marginTop: 0 }}>
            <div className="panel-head">
              <div>
                <h3>Loopback provider probe &amp; test inference</h3>
                <p>Strictly restricted to loopback endpoints (127.0.0.1 / localhost)</p>
              </div>
              <Server size={17} color="#7dd3fc" />
            </div>
            <div className="two-col" style={{ marginBottom: 10 }}>
              <select
                className="select"
                value={providerType}
                onChange={(e) => {
                  const kind = e.target.value;
                  setProviderType(kind);
                  if (kind === 'ollama') setProbeUrl('http://127.0.0.1:11434');
                  if (kind === 'magnitude') setProbeUrl('http://127.0.0.1:10100');
                  if (kind === 'custom') setProbeUrl('http://127.0.0.1:1234');
                }}
              >
                <option value="ollama">Ollama (11434)</option>
                <option value="magnitude">Magnitude (10100)</option>
                <option value="custom">Custom OpenAI-Compatible</option>
              </select>
              <input className="input mono" value={probeUrl} onChange={(e) => setProbeUrl(e.target.value)} />
            </div>
            <button type="button" className="btn btn-outline btn-sm" onClick={handleProbeProvider} disabled={!!busy}>
              {busy === 'probe' ? <RefreshCw size={13} className="spin" /> : <Activity size={13} />}
              Test loopback connection
            </button>

            {probeResult && (
              <div className={`notice ${probeResult.connected ? 'success' : ''}`} style={{ marginTop: 10 }}>
                <span>
                  {probeResult.connected
                    ? `Connected (${probeResult.latency_ms} ms) · ${probeResult.models?.length || 0} model(s)`
                    : `Offline: ${probeResult.error || 'Not reachable'}`}
                </span>
              </div>
            )}

            {mode === 'advanced' && (
              <div style={{ borderTop: '1px solid #1d2a3d', marginTop: 14, paddingTop: 14 }}>
                <label style={{ fontSize: 11, color: '#8496ae', display: 'block', marginBottom: 6 }}>
                  Test Inference Prompt ({activeModel || aiStatus?.model || 'default'})
                </label>
                <textarea
                  className="textarea mono"
                  rows={2}
                  value={testPrompt}
                  onChange={(e) => setTestPrompt(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  style={{ marginTop: 8 }}
                  disabled={!!busy}
                  onClick={handleTestInference}
                >
                  {busy === 'chat' ? <RefreshCw size={13} className="spin" /> : <Zap size={13} />}
                  Run test inference
                </button>

                {chatRes && (
                  <pre className="code-box" style={{ marginTop: 10 }}>
                    {chatRes.ok
                      ? `${chatRes.content}\n\n[Latency: ${chatRes.latency_ms} ms · ${chatRes.tokens_per_second ?? '—'} tok/s]`
                      : `Error: ${chatRes.error}`}
                  </pre>
                )}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div style={{ display: 'grid', gap: 15 }}>
          <form
            className="panel"
            style={{ marginTop: 0 }}
            onSubmit={(e) => {
              e.preventDefault();
              loadHf();
            }}
          >
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 10, alignItems: 'end' }}>
              <div>
                <label style={{ fontSize: 11, color: '#8496ae', display: 'block', marginBottom: 4 }}>Search model or topic</label>
                <input className="input" value={hfQuery} onChange={(e) => setHfQuery(e.target.value)} placeholder="qwen2.5-coder, llama, security" />
              </div>
              <div>
                <label style={{ fontSize: 11, color: '#8496ae', display: 'block', marginBottom: 4 }}>Author</label>
                <input className="input" value={hfAuthor} onChange={(e) => setHfAuthor(e.target.value)} placeholder="Qwen" />
              </div>
              <div>
                <label style={{ fontSize: 11, color: '#8496ae', display: 'block', marginBottom: 4 }}>Sort</label>
                <select className="select" value={hfSort} onChange={(e) => setHfSort(e.target.value)}>
                  <option value="downloads">Most Downloaded</option>
                  <option value="trendingScore">Trending</option>
                  <option value="lastModified">Recently Updated</option>
                  <option value="likes">Most Liked</option>
                </select>
              </div>
              <button type="submit" className="btn btn-scan" disabled={hfLoading}>
                {hfLoading ? <RefreshCw size={15} className="spin" /> : <Search size={15} />}
                Search Hub
              </button>
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 12 }}>
              <button
                type="button"
                className={`tab-btn ${onlySupported ? 'active' : ''}`}
                onClick={() => setOnlySupported((s) => !s)}
              >
                <CheckCircle2 size={13} /> Supported on My PC Only
              </button>
              <button
                type="button"
                className={`tab-btn ${onlySafeFormat ? 'active' : ''}`}
                onClick={() => setOnlySafeFormat((s) => !s)}
              >
                <ShieldCheck size={13} /> Hide Pickle Risk
              </button>
              <button
                type="button"
                className={`tab-btn ${hfGguf ? 'active' : ''}`}
                onClick={() => {
                  const next = !hfGguf;
                  setHfGguf(next);
                  loadHf({ gguf: next });
                }}
              >
                GGUF Only: {hfGguf ? 'ON' : 'OFF'}
              </button>
              {['all', 'code', 'security'].map((c) => (
                <button
                  key={c}
                  type="button"
                  className={`tab-btn ${hfCap === c ? 'active' : ''}`}
                  onClick={() => setHfCap(c)}
                >
                  {c === 'all' ? 'All capabilities' : `${c}-focused`}
                </button>
              ))}
            </div>
          </form>

          {hfError && <div className="notice">{hfError}</div>}

          <div className="three-col">
            {displayedHf.map((m) => {
              const compat = m.system_compatibility || {};
              const safety = m.safety_audit || {};
              return (
                <article className="panel" key={m.id} style={{ marginTop: 0, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 10 }}>
                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, alignItems: 'flex-start' }}>
                      <div style={{ minWidth: 0 }}>
                        <b className="mono" style={{ fontSize: 12.5, wordBreak: 'break-word' }}>{m.name}</b>
                        <div style={{ fontSize: 11, color: '#8496ae', marginTop: 2 }}>
                          {m.author} {m.license ? `· ${m.license}` : '· No license tag'}
                        </div>
                      </div>
                      <a href={m.url} target="_blank" rel="noreferrer" className="icon-btn" style={{ width: 28, height: 28 }}>
                        <ExternalLink size={13} />
                      </a>
                    </div>

                    <div className="mono" style={{ fontSize: 11, color: '#7dd3fc', marginTop: 8 }}>
                      {m.parameter_count || 'Size unknown'} · {formatCompact(m.downloads)} dl · {formatCompact(m.likes)} likes
                    </div>

                    {/* System Compatibility & Safety Check Badges */}
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 9 }}>
                      <span className={`pill ${compatibilityPillClass(compat.status)}`}>
                        <Cpu size={10} /> {compat.status || 'Unknown Fit'}
                      </span>
                      <span className={`pill ${safetyPillClass(safety.risk_level)}`}>
                        {safety.risk_level === 'High' ? <ShieldAlert size={10} /> : <ShieldCheck size={10} />}
                        {safety.verdict || 'Check Files'}
                      </span>
                      {m.gated && (
                        <span className="pill warn"><Lock size={10} /> Gated</span>
                      )}
                    </div>

                    <p style={{ fontSize: 11, color: '#8fa3bd', lineHeight: 1.45, margin: '8px 0 0' }}>
                      {compat.reason}
                    </p>
                  </div>

                  <div style={{ display: 'flex', gap: 8, borderTop: '1px solid #1c2a3f', paddingTop: 10 }}>
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => openHfDetail(m)}>
                      <ShieldCheck size={13} /> Safety &amp; PC Fit
                    </button>
                    <button type="button" className="btn btn-ghost btn-sm" onClick={() => copyText(m.ollama_command, m.id)}>
                      {copiedKey === m.id ? <Check size={13} color="#34d399" /> : <Copy size={13} />}
                      {copiedKey === m.id ? 'Copied' : 'Copy cmd'}
                    </button>
                  </div>
                </article>
              );
            })}
            {!hfLoading && displayedHf.length === 0 && (
              <div className="panel" style={{ gridColumn: '1 / -1' }}>
                <div className="empty-state">
                  No repositories matched the current hardware/safety filters. Try clearing &ldquo;Supported on My PC Only&rdquo; or searching another size (e.g. <code>qwen2.5:1.5b</code> or <code>llama3.2:3b</code>).
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {hfModal && (
        <div className="modal-backdrop" onClick={() => setHfModal(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-head">
              <div>
                <h3>Hugging Face Safety Audit &amp; System Compatibility</h3>
                <p className="mono" style={{ color: '#7dd3fc' }}>{hfModal.summary.id}</p>
              </div>
              <button type="button" className="icon-btn" onClick={() => setHfModal(null)}>
                <X size={16} />
              </button>
            </div>
            {hfModal.loading ? (
              <div className="empty-state">Inspecting live repository files and host hardware…</div>
            ) : hfModal.error ? (
              <div className="notice">{hfModal.error}</div>
            ) : (
              (() => {
                const d = hfModal.detail || hfModal.summary;
                const compat = d.system_compatibility || {};
                const safety = d.safety_audit || {};
                return (
                  <div style={{ display: 'grid', gap: 14 }}>
                    <div className="intel-grid">
                      <div className="intel-item">
                        <span>SYSTEM SUPPORT</span>
                        <b>{compat.status || 'Unknown'}</b>
                      </div>
                      <div className="intel-item">
                        <span>EST. RAM NEEDED</span>
                        <b>
                          {compat.estimated_min_ram_gb ? `${compat.estimated_min_ram_gb}–${compat.estimated_rec_ram_gb} GB` : 'Unknown'}
                        </b>
                      </div>
                      <div className="intel-item">
                        <span>RUN PATH</span>
                        <b>{compat.accel || 'CPU/RAM'}</b>
                      </div>
                      <div className="intel-item">
                        <span>SAFETY VERDICT</span>
                        <b>{safety.verdict || 'Verify files'}</b>
                      </div>
                    </div>

                    <div className="panel" style={{ marginTop: 0, background: '#09111d', padding: 14 }}>
                      <div className="nav-label" style={{ paddingLeft: 0 }}>1. SYSTEM COMPATIBILITY CHECK</div>
                      <p style={{ margin: 0, fontSize: 12.5, lineHeight: 1.55, color: '#dbe7f6' }}>
                        {compat.reason}
                      </p>
                    </div>

                    <div className="panel" style={{ marginTop: 0, background: '#09111d', padding: 14 }}>
                      <div className="nav-label" style={{ paddingLeft: 0 }}>2. MODEL REPOSITORY SAFETY CHECKS</div>
                      <div style={{ display: 'grid', gap: 7 }}>
                        {(safety.checks || []).map((c, idx) => (
                          <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, fontSize: 12 }}>
                            <span><b>{c.label}:</b> {c.detail}</span>
                            <span className={`pill ${c.ok === true ? 'good' : c.ok === false ? 'bad' : ''}`}>
                              {c.ok === true ? 'PASS' : c.ok === false ? 'WARN' : 'INFO'}
                            </span>
                          </div>
                        ))}
                      </div>
                      {safety.warnings?.length > 0 && (
                        <div className="notice" style={{ marginTop: 10 }}>
                          <AlertTriangle size={15} />
                          <div>
                            {safety.warnings.map((w, i) => (
                              <div key={i}>{w}</div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>

                    <label className="authorization">
                      <input
                        type="checkbox"
                        checked={hfModal.approved}
                        onChange={(e) => setHfModal((prev) => ({ ...prev, approved: e.target.checked }))}
                      />
                      I reviewed the safety checks, license ({d.license || 'unspecified'}), and system fit. Show manual pull commands.
                    </label>
                    {hfModal.approved && (
                      <pre className="code-box">{d.ollama_command}{'\n'}huggingface-cli download {d.id}</pre>
                    )}
                  </div>
                );
              })()
            )}
          </div>
        </div>
      )}
    </div>
  );
}
