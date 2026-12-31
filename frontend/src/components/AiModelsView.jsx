import React, { useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Check,
  Copy,
  Cpu,
  ExternalLink,
  Globe,
  Lock,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  X,
  Zap,
} from 'lucide-react';
import {
  fetchHfModelDetail,
  fetchHfModels,
  runAiChat,
  testLocalProvider,
} from '../api';

function formatCompact(n) {
  if (!n || Number.isNaN(Number(n))) return '0';
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

export function AiModelsView({
  aiStatus,
  activeModel,
  setActiveModel,
  ollamaUrl,
  onRefreshAi,
}) {
  const [subTab, setSubTab] = useState('local');
  const [providerType, setProviderType] = useState('ollama');
  const [probeUrl, setProbeUrl] = useState(ollamaUrl || 'http://127.0.0.1:11434');
  const [probeResult, setProbeResult] = useState(null);
  const [testPrompt, setTestPrompt] = useState('Reply exactly: Hackend local AI connected.');
  const [chatRes, setChatRes] = useState(null);
  const [busy, setBusy] = useState('');

  // Hugging Face Explorer state
  const [hfQuery, setHfQuery] = useState('qwen2.5-coder');
  const [hfAuthor, setHfAuthor] = useState('');
  const [hfSort, setHfSort] = useState('downloads');
  const [hfGguf, setHfGguf] = useState(true);
  const [hfCap, setHfCap] = useState('all');
  const [hfModels, setHfModels] = useState([]);
  const [hfError, setHfError] = useState('');
  const [hfLoading, setHfLoading] = useState(false);
  const [hfModal, setHfModal] = useState(null);
  const [copiedKey, setCopiedKey] = useState('');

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
    if (hfCap === 'code') return m.is_code_focused;
    if (hfCap === 'security') return m.is_security_focused;
    return true;
  });

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> LOCAL AI CONTROL CENTER & HUGGING FACE HUB
          </div>
          <h1>AI models & Hugging Face explorer</h1>
          <p>
            Manage loopback Ollama / Magnitude / OpenAI-compatible engines, run inference telemetry checks, and discover GGUF models safely.
          </p>
        </div>
        <div className="tab-bar" style={{ marginBottom: 0, borderBottom: 0, paddingBottom: 0 }}>
          <button
            type="button"
            className={`tab-btn ${subTab === 'local' ? 'active' : ''}`}
            onClick={() => setSubTab('local')}
          >
            <Cpu size={14} /> Local AI Control
          </button>
          <button
            type="button"
            className={`tab-btn ${subTab === 'hf' ? 'active' : ''}`}
            onClick={() => setSubTab('hf')}
          >
            <Globe size={14} /> Hugging Face Explorer
          </button>
        </div>
      </div>

      {subTab === 'local' ? (
        <div style={{ display: 'grid', gap: 15 }}>
          <div className="two-col">
            <div className="panel">
              <div className="panel-head">
                <div>
                  <h3>Local Ollama status & model selection</h3>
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
                        <tr
                          key={m.name}
                          className="hoverable"
                          onClick={() => setActiveModel(m.name)}
                        >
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

            <div className="panel">
              <div className="panel-head">
                <div>
                  <h3>Loopback provider probe & test inference</h3>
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
                <input
                  className="input mono"
                  value={probeUrl}
                  onChange={(e) => setProbeUrl(e.target.value)}
                />
              </div>
              <button
                type="button"
                className="btn btn-outline btn-sm"
                onClick={handleProbeProvider}
                disabled={!!busy}
              >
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
            </div>
          </div>
        </div>
      ) : (
        <div style={{ display: 'grid', gap: 15 }}>
          <form
            className="panel"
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
            {displayedHf.map((m) => (
              <article className="panel" key={m.id} style={{ marginTop: 0, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 10 }}>
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, alignItems: 'flex-start' }}>
                    <div style={{ minWidth: 0 }}>
                      <b className="mono" style={{ fontSize: 12, wordBreak: 'break-word' }}>{m.name}</b>
                      <div style={{ fontSize: 11, color: '#8496ae', marginTop: 2 }}>
                        {m.author} {m.license ? `· ${m.license}` : ''}
                      </div>
                    </div>
                    <a href={m.url} target="_blank" rel="noreferrer" className="icon-btn" style={{ width: 28, height: 28 }}>
                      <ExternalLink size={13} />
                    </a>
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: '#7dd3fc', marginTop: 8 }}>
                    {m.parameter_count || 'Size unknown'} · {formatCompact(m.downloads)} dl · {formatCompact(m.likes)} likes
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 8 }}>
                    {(m.formats || []).map((fmt) => (
                      <span key={fmt} className="pill">{fmt}</span>
                    ))}
                    {m.gated && (
                      <span className="pill warn"><Lock size={10} /> Gated</span>
                    )}
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 8, borderTop: '1px solid #1c2a3f', paddingTop: 10 }}>
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => openHfDetail(m)}>
                    <ShieldCheck size={13} /> Compatibility
                  </button>
                  <button type="button" className="btn btn-ghost btn-sm" onClick={() => copyText(m.ollama_command, m.id)}>
                    {copiedKey === m.id ? <Check size={13} color="#34d399" /> : <Copy size={13} />}
                    {copiedKey === m.id ? 'Copied' : 'Copy cmd'}
                  </button>
                </div>
              </article>
            ))}
          </div>
        </div>
      )}

      {hfModal && (
        <div className="modal-backdrop" onClick={() => setHfModal(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-head">
              <div>
                <h3>Repository Compatibility Review</h3>
                <p className="mono" style={{ color: '#7dd3fc' }}>{hfModal.summary.id}</p>
              </div>
              <button type="button" className="icon-btn" onClick={() => setHfModal(null)}>
                <X size={16} />
              </button>
            </div>
            {hfModal.loading ? (
              <div className="empty-state">Inspecting live Hugging Face repository metadata…</div>
            ) : hfModal.error ? (
              <div className="notice">{hfModal.error}</div>
            ) : (
              (() => {
                const d = hfModal.detail || hfModal.summary;
                return (
                  <div style={{ display: 'grid', gap: 12 }}>
                    <div className="intel-grid">
                      <div className="intel-item"><span>LICENSE</span><b>{d.license || 'Unspecified'}</b></div>
                      <div className="intel-item"><span>EST. MIN RAM</span><b>{d.hardware_estimate?.min_ram_gb ? `${d.hardware_estimate.min_ram_gb} GB` : 'Unknown'}</b></div>
                      <div className="intel-item"><span>RECOMMENDED</span><b>{d.hardware_estimate?.recommended_ram_gb ? `${d.hardware_estimate.recommended_ram_gb} GB` : 'Unknown'}</b></div>
                      <div className="intel-item"><span>RUNTIMES</span><b>{(d.compatible_runtimes || []).join(', ') || 'Verify files'}</b></div>
                    </div>
                    <label className="authorization">
                      <input
                        type="checkbox"
                        checked={hfModal.approved}
                        onChange={(e) => setHfModal((prev) => ({ ...prev, approved: e.target.checked }))}
                      />
                      I have reviewed the repository license and want to view manual local pull commands (no auto-execution).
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
