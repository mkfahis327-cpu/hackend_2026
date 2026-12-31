import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  BarChart3,
  Check,
  Cpu,
  Gauge,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Trash2,
  Zap,
} from 'lucide-react';
import {
  deleteAiRoleAssignment,
  fetchAiMetrics,
  fetchAiRoleAssignments,
  fetchModelBenchmarks,
  fetchSystemCompatibility,
  runAiChat,
  runModelBenchmark,
  saveAiRoleAssignment,
  testLocalProvider,
} from '../api';

const DEFAULT_PROVIDERS = [
  { id: 'ollama-default', name: 'Ollama', provider_type: 'ollama', base_url: 'http://127.0.0.1:11434' },
  { id: 'magnitude-default', name: 'Magnitude', provider_type: 'magnitude', base_url: 'http://127.0.0.1:10100' },
];
const CONTROL_TABS = [
  ['providers', 'Providers'],
  ['inventory', 'Model inventory'],
  ['benchmarks', 'Benchmarks'],
  ['roles', 'Model roles'],
  ['monitor', 'Inference monitor'],
];
const MODEL_ROLES = [
  ['security_analyst', 'Security Analyst'],
  ['code_reviewer', 'Code Reviewer'],
  ['report_writer', 'Report Writer'],
  ['second_opinion', 'Second Opinion'],
];

function loadProviders() {
  try {
    const saved = JSON.parse(localStorage.getItem('hackend.ai.providers') || '[]');
    if (!Array.isArray(saved)) return DEFAULT_PROVIDERS;
    const valid = saved.filter((provider) => (
      provider
      && typeof provider.id === 'string'
      && typeof provider.name === 'string'
      && ['ollama', 'magnitude', 'custom'].includes(provider.provider_type)
      && typeof provider.base_url === 'string'
    ));
    const defaults = DEFAULT_PROVIDERS.map((provider) => (
      valid.find((savedProvider) => savedProvider.id === provider.id) || provider
    ));
    const custom = valid.filter((provider) => !DEFAULT_PROVIDERS.some((item) => item.id === provider.id));
    return [...defaults, ...custom].slice(0, 10);
  } catch {
    return DEFAULT_PROVIDERS;
  }
}

function modelKey(providerId, modelId) {
  return `${providerId}::${modelId}`;
}

export function AiControlCenterView({ roleAssignments = {}, onRoleAssignmentsChange }) {
  const [tab, setTab] = useState('providers');
  const [providers, setProviders] = useState(loadProviders);
  const [providerResults, setProviderResults] = useState({});
  const [providerFilter, setProviderFilter] = useState('all');
  const [newProviderName, setNewProviderName] = useState('');
  const [newProviderUrl, setNewProviderUrl] = useState('http://127.0.0.1:1234');
  const [selectedModel, setSelectedModel] = useState('');
  const [testPrompt, setTestPrompt] = useState('Reply exactly: Secura local AI connected.');
  const [inferenceResult, setInferenceResult] = useState(null);
  const [benchmarkResult, setBenchmarkResult] = useState(null);
  const [benchmarkHistory, setBenchmarkHistory] = useState([]);
  const [compareA, setCompareA] = useState('');
  const [compareB, setCompareB] = useState('');
  const [metrics, setMetrics] = useState(null);
  const [system, setSystem] = useState(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const models = useMemo(() => providers.flatMap((provider) => (
    (providerResults[provider.id]?.models || []).map((model) => ({
      ...model,
      provider_id: provider.id,
      provider_name: provider.name,
      provider_type: provider.provider_type,
      base_url: provider.base_url,
      key: modelKey(provider.id, model.id || model.name),
    }))
  )), [providers, providerResults]);
  const currentModel = models.find((model) => model.key === selectedModel) || models[0] || null;
  const filteredModels = models.filter((model) => providerFilter === 'all' || model.provider_type === providerFilter);
  const benchmarkA = benchmarkHistory.find((item) => String(item.id) === compareA);
  const benchmarkB = benchmarkHistory.find((item) => String(item.id) === compareB);

  useEffect(() => {
    try {
      localStorage.setItem('hackend.ai.providers', JSON.stringify(providers));
    } catch (storageError) {
      setError(`Unable to save provider settings in this browser: ${storageError.message}`);
    }
  }, [providers]);

  useEffect(() => {
    fetchAiRoleAssignments()
      .then((response) => onRoleAssignmentsChange?.(response.items || {}))
      .catch((requestError) => setError(requestError.message || 'Unable to load model role assignments.'));
    fetchModelBenchmarks()
      .then((response) => setBenchmarkHistory(response.items || []))
      .catch((requestError) => setError(requestError.message || 'Unable to load benchmark history.'));
    refreshMetrics();
    fetchSystemCompatibility()
      .then((response) => setSystem(response.system || null))
      .catch((requestError) => setError(requestError.message || 'Unable to load local system metrics.'));
    testAllProviders();
  }, []);

  useEffect(() => {
    if (models.length && !models.some((model) => model.key === selectedModel)) {
      setSelectedModel(models[0].key);
    }
  }, [models, selectedModel]);

  async function refreshMetrics() {
    try {
      const result = await fetchAiMetrics(100);
      setMetrics(result);
    } catch (requestError) {
      setError(requestError.message || 'Unable to load inference metrics.');
    }
  }

  async function testProvider(provider) {
    setError('');
    setBusy(`provider-${provider.id}`);
    setProviderResults((current) => ({
      ...current,
      [provider.id]: { ...(current[provider.id] || {}), status: 'checking' },
    }));
    try {
      const result = await testLocalProvider({
        provider_type: provider.provider_type,
        base_url: provider.base_url,
      });
      setProviderResults((current) => ({
        ...current,
        [provider.id]: {
          ...result,
          status: result.connected ? 'online' : 'offline',
          models: result.models || [],
        },
      }));
    } catch (requestError) {
      setProviderResults((current) => ({
        ...current,
        [provider.id]: { status: 'offline', models: [], error: requestError.message },
      }));
      setError(requestError.message || `Unable to test ${provider.name}.`);
    } finally {
      setBusy('');
    }
  }

  async function testAllProviders() {
    for (const provider of providers) {
      await testProvider(provider);
    }
  }

  function addCustomProvider(event) {
    event.preventDefault();
    if (!newProviderName.trim() || !newProviderUrl.trim()) {
      setError('Enter a provider name and loopback endpoint.');
      return;
    }
    if (providers.length >= 10) {
      setError('The provider inventory supports up to 10 configured entries.');
      return;
    }
    const id = `custom-${crypto.randomUUID()}`;
    setProviders((current) => [...current, {
      id,
      name: newProviderName.trim(),
      provider_type: 'custom',
      base_url: newProviderUrl.trim(),
    }]);
    setProviderResults((current) => ({ ...current, [id]: { status: 'unchecked', models: [] } }));
    setNewProviderName('');
    setError('');
  }

  async function removeCustomProvider(provider) {
    const assigned = Object.entries(roleAssignments).filter(([, value]) => (
      value?.provider_type === provider.provider_type && value?.base_url === provider.base_url
    ));
    for (const [role] of assigned) {
      try {
        await deleteAiRoleAssignment(role);
      } catch (requestError) {
        setError(requestError.message || `Unable to clear the ${role} assignment.`);
        return;
      }
    }
    if (assigned.length) {
      const updated = { ...roleAssignments };
      assigned.forEach(([role]) => delete updated[role]);
      onRoleAssignmentsChange?.(updated);
    }
    setProviders((current) => current.filter((item) => item.id !== provider.id));
    setProviderResults((current) => {
      const updated = { ...current };
      delete updated[provider.id];
      return updated;
    });
  }

  async function assignRole(role, key) {
    const model = models.find((item) => item.key === key);
    if (!model) {
      if (!roleAssignments[role]) return;
      try {
        await deleteAiRoleAssignment(role);
        const updated = { ...roleAssignments };
        delete updated[role];
        onRoleAssignmentsChange?.(updated);
      } catch (requestError) {
        setError(requestError.message || 'Unable to clear model assignment.');
      }
      return;
    }
    setError('');
    try {
      const assignment = await saveAiRoleAssignment(role, {
        provider_type: model.provider_type,
        base_url: model.base_url,
        model_id: model.id || model.name,
      });
      onRoleAssignmentsChange?.({ ...roleAssignments, [role]: { ...assignment, provider_id: model.provider_id } });
    } catch (requestError) {
      setError(requestError.message || 'Unable to save model assignment.');
    }
  }

  async function runInferenceTest() {
    if (!currentModel) {
      setError('Connect a local provider and discover at least one model first.');
      return;
    }
    setBusy('inference');
    setError('');
    setInferenceResult(null);
    try {
      const result = await runAiChat({
        provider_type: currentModel.provider_type,
        base_url: currentModel.base_url,
        model_id: currentModel.id || currentModel.name,
        messages: [{ role: 'user', content: testPrompt }],
        max_tokens: 256,
      });
      setInferenceResult(result);
      await refreshMetrics();
    } catch (requestError) {
      setError(requestError.message || 'Local inference test failed.');
      await refreshMetrics();
    } finally {
      setBusy('');
    }
  }

  async function runBenchmark() {
    if (!currentModel) {
      setError('Connect a provider and select a discovered local model before benchmarking.');
      return;
    }
    setBusy('benchmark');
    setError('');
    setBenchmarkResult(null);
    try {
      const result = await runModelBenchmark({
        provider_type: currentModel.provider_type,
        base_url: currentModel.base_url,
        model_id: currentModel.id || currentModel.name,
      });
      setBenchmarkResult(result);
      setBenchmarkHistory((current) => [result, ...current.filter((item) => item.id !== result.id)]);
      setCompareA(String(result.id));
      await refreshMetrics();
    } catch (requestError) {
      setError(requestError.message || 'Model benchmark failed.');
      await refreshMetrics();
    } finally {
      setBusy('');
    }
  }

  return (
    <div className="ai-control-center">
      <div className="page-heading">
        <div>
          <div className="eyebrow"><span /> LOCAL PROVIDERS · MODEL EVALUATION</div>
          <h1>AI Control Center</h1>
          <p>Manage loopback model providers, compare scanner performance, assign specialist roles, and review inference telemetry.</p>
        </div>
        <button type="button" className="btn btn-ghost" onClick={testAllProviders} disabled={!!busy}>
          <RefreshCw size={14} /> Refresh providers
        </button>
      </div>

      <div className="tab-bar ai-control-tabs" role="tablist" aria-label="AI Control Center sections">
        {CONTROL_TABS.map(([id, label]) => (
          <button type="button" key={id} role="tab" aria-selected={tab === id} className={`tab-btn ${tab === id ? 'active' : ''}`} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </div>

      {error && <div className="notice project-error" role="alert">{error}</div>}

      {tab === 'providers' && (
        <div className="ai-control-section">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h3><Server size={15} /> Configured local providers</h3>
                <p>Endpoints are validated by the backend and restricted to localhost or loopback IPs. Provider settings stay in this browser.</p>
              </div>
            </div>
            <div className="provider-card-list">
              {providers.map((provider) => {
                const result = providerResults[provider.id] || {};
                return (
                  <article className="provider-card" key={provider.id}>
                    <div className="provider-card-heading">
                      <div>
                        <b>{provider.name}</b>
                        <small>{provider.provider_type} · {provider.base_url}</small>
                      </div>
                      <span className={`pill ${result.status === 'online' ? 'good' : result.status === 'offline' ? 'bad' : ''}`}>
                        {result.status || 'Not checked'}
                      </span>
                    </div>
                    {result.error && <p className="provider-error">{result.error}</p>}
                    <p className="provider-model-count">
                      {result.connected
                        ? `${result.models?.length || 0} model(s) discovered${result.latency_ms != null ? ` · ${result.latency_ms} ms probe` : ''}`
                        : result.status === 'checking' ? 'Checking local endpoint…' : 'No live models discovered yet.'}
                    </p>
                    <div className="provider-card-actions">
                      <button type="button" className="btn btn-outline btn-sm" disabled={!!busy} onClick={() => testProvider(provider)}>
                        {busy === `provider-${provider.id}` ? <RefreshCw size={13} className="spin" /> : <Activity size={13} />}
                        Test connection &amp; list models
                      </button>
                      {provider.provider_type === 'custom' && (
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => removeCustomProvider(provider)}>
                          <Trash2 size={13} /> Remove
                        </button>
                      )}
                    </div>
                  </article>
                );
              })}
            </div>
          </section>
          <section className="panel">
            <div className="panel-head">
              <div>
                <h3><Plus size={15} /> Add a custom OpenAI-compatible provider</h3>
                <p>Only local loopback services are accepted. API keys are not stored in the browser or assigned role records.</p>
              </div>
            </div>
            <form className="provider-add-form" onSubmit={addCustomProvider}>
              <input className="input" value={newProviderName} onChange={(event) => setNewProviderName(event.target.value)} placeholder="Provider name" aria-label="Provider name" />
              <input className="input mono" value={newProviderUrl} onChange={(event) => setNewProviderUrl(event.target.value)} placeholder="http://127.0.0.1:1234" aria-label="Provider endpoint" />
              <button type="submit" className="btn btn-scan"><Plus size={14} /> Add provider</button>
            </form>
            <div className="provider-test-box">
              <label className="form-label" htmlFor="inference-model-select">Test model</label>
              <select id="inference-model-select" className="select" value={currentModel?.key || ''} onChange={(event) => setSelectedModel(event.target.value)}>
                {models.map((model) => <option key={model.key} value={model.key}>{model.provider_name} · {model.id || model.name}</option>)}
              </select>
              <textarea className="textarea" rows={2} value={testPrompt} onChange={(event) => setTestPrompt(event.target.value)} aria-label="Test inference prompt" />
              <button type="button" className="btn btn-outline" disabled={!!busy || !currentModel} onClick={runInferenceTest}>
                {busy === 'inference' ? <RefreshCw size={14} className="spin" /> : <Zap size={14} />}
                Run test inference
              </button>
              {inferenceResult && (
                <pre className="code-box">{inferenceResult.content}{`\n\nLatency ${inferenceResult.latency_ms} ms · ${inferenceResult.tokens_per_second ?? '—'} tokens/s`}</pre>
              )}
            </div>
          </section>
        </div>
      )}

      {tab === 'inventory' && (
        <section className="panel">
          <div className="panel-head">
            <div>
              <h3><Cpu size={15} /> Discovered model inventory</h3>
              <p>{models.length} model(s) returned by provider checks. Offline, unqueried, or unavailable models are not shown as installed.</p>
            </div>
            <select className="select inventory-filter" value={providerFilter} onChange={(event) => setProviderFilter(event.target.value)} aria-label="Filter provider inventory">
              <option value="all">All providers</option>
              <option value="ollama">Ollama</option>
              <option value="magnitude">Magnitude</option>
              <option value="custom">Custom</option>
            </select>
          </div>
          {filteredModels.length ? (
            <div className="model-inventory-grid">
              {filteredModels.map((model) => (
                <article className="model-inventory-card" key={model.key}>
                  <div>
                    <span className="pill">{model.provider_name}</span>
                    <b>{model.id || model.name}</b>
                    <small>{model.owned_by || model.family || model.parameter_size || 'Local model'}</small>
                  </div>
                  <button type="button" className={`btn btn-sm ${selectedModel === model.key ? 'btn-primary' : 'btn-ghost'}`} onClick={() => setSelectedModel(model.key)}>
                    {selectedModel === model.key ? <Check size={13} /> : <Cpu size={13} />}
                    {selectedModel === model.key ? 'Selected' : 'Select'}
                  </button>
                </article>
              ))}
            </div>
          ) : (
            <div className="empty-state">No models in this filter. Test a provider to discover its current model list.</div>
          )}
        </section>
      )}

      {tab === 'benchmarks' && (
        <div className="ai-control-section">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h3><BarChart3 size={15} /> Scanner model benchmark</h3>
                <p>Four built-in training samples are compared with deterministic scanner rule IDs. This is a local model-quality check, not a security certification.</p>
              </div>
            </div>
            <div className="benchmark-run-row">
              <label className="form-label" htmlFor="benchmark-model-select">Model to test</label>
              <select id="benchmark-model-select" className="select" value={currentModel?.key || ''} onChange={(event) => setSelectedModel(event.target.value)}>
                {models.map((model) => <option key={model.key} value={model.key}>{model.provider_name} · {model.id || model.name}</option>)}
              </select>
              <button type="button" className="btn btn-scan" onClick={runBenchmark} disabled={!!busy || !currentModel}>
                {busy === 'benchmark' ? <RefreshCw size={14} className="spin" /> : <Play size={14} />}
                {busy === 'benchmark' ? 'Evaluating 4 samples…' : 'Run benchmark'}
              </button>
            </div>
            <p className="muted">The model is asked to return rule IDs as JSON; metrics include true and false positives against the static rules. Inference events are recorded in the monitor.</p>
            {benchmarkResult && (
              <div className="benchmark-result">
                <div className="stats-grid">
                  <div className="stat-card"><div className="stat-copy"><span>Detection accuracy</span><strong>{benchmarkResult.detection_accuracy_pct}%</strong></div></div>
                  <div className="stat-card"><div className="stat-copy"><span>False-positive rate</span><strong>{benchmarkResult.false_positive_rate_pct}%</strong></div></div>
                  <div className="stat-card"><div className="stat-copy"><span>Valid JSON output</span><strong>{benchmarkResult.json_reliability_pct}%</strong></div></div>
                </div>
                <div className="benchmark-evaluations">
                  {benchmarkResult.evaluations?.map((evaluation) => (
                    <div key={evaluation.sample_id}>
                      <b>{evaluation.sample_name}</b>
                      <span className={`pill ${evaluation.json_valid ? 'good' : 'bad'}`}>{evaluation.json_valid ? 'Valid JSON' : 'Invalid JSON'}</span>
                      <small>Expected: {evaluation.expected_rule_ids.join(', ') || 'none'} · Detected: {evaluation.detected_rule_ids.join(', ') || 'none'}</small>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
          <section className="panel">
            <div className="panel-head">
              <div><h3>Compare benchmark runs</h3><p>Runs use the same fixed vulnerable sample set.</p></div>
            </div>
            <div className="benchmark-compare-selects">
              <select className="select" value={compareA} onChange={(event) => setCompareA(event.target.value)} aria-label="First benchmark run">
                <option value="">Select run A</option>
                {benchmarkHistory.map((item) => <option key={item.id} value={String(item.id)}>{item.model_id} · {new Date(item.created_at).toLocaleString()}</option>)}
              </select>
              <select className="select" value={compareB} onChange={(event) => setCompareB(event.target.value)} aria-label="Second benchmark run">
                <option value="">Select run B</option>
                {benchmarkHistory.map((item) => <option key={item.id} value={String(item.id)}>{item.model_id} · {new Date(item.created_at).toLocaleString()}</option>)}
              </select>
            </div>
            {benchmarkA && benchmarkB ? (
              <div className="benchmark-compare-table">
                <div><b>Metric</b><b>{benchmarkA.model_id}</b><b>{benchmarkB.model_id}</b></div>
                <div><span>Detection accuracy</span><span>{benchmarkA.detection_accuracy_pct}%</span><span>{benchmarkB.detection_accuracy_pct}%</span></div>
                <div><span>False-positive rate</span><span>{benchmarkA.false_positive_rate_pct}%</span><span>{benchmarkB.false_positive_rate_pct}%</span></div>
                <div><span>Structured JSON reliability</span><span>{benchmarkA.json_reliability_pct}%</span><span>{benchmarkB.json_reliability_pct}%</span></div>
              </div>
            ) : <div className="empty-state">Select two saved runs to compare.</div>}
          </section>
        </div>
      )}

      {tab === 'roles' && (
        <section className="panel">
          <div className="panel-head">
            <div>
              <h3><ShieldCheck size={15} /> Role-based model assignments</h3>
              <p>Assignments are saved locally and used when the matching AI analysis role is requested. Unassigned roles fall back to the currently selected Ollama model.</p>
            </div>
          </div>
          <div className="role-assignment-grid">
            {MODEL_ROLES.map(([role, label]) => {
              const assignment = roleAssignments[role];
              const assignedModel = models.find((model) => (
                model.provider_type === assignment?.provider_type
                && model.base_url === assignment?.base_url
                && (model.id || model.name) === assignment?.model_id
              ));
              return (
                <div className="role-assignment-card" key={role}>
                  <b>{label}</b>
                  <small>{role.replaceAll('_', ' ')}</small>
                  <select
                    className="select"
                    value={assignedModel?.key || ''}
                    onChange={(event) => assignRole(role, event.target.value)}
                    aria-label={`${label} model`}
                  >
                    <option value="">Use the default Ollama model</option>
                    {models.map((model) => <option key={model.key} value={model.key}>{model.provider_name} · {model.id || model.name}</option>)}
                  </select>
                  {assignment && <span className="pill good">Assigned · {assignment.model_id}</span>}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {tab === 'monitor' && (
        <div className="ai-control-section">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h3><Gauge size={15} /> Inference telemetry</h3>
                <p>Metrics include chat tests, finding explanations, and benchmark calls recorded by this app.</p>
              </div>
              <button type="button" className="btn btn-ghost btn-sm" onClick={refreshMetrics}>
                <RefreshCw size={13} /> Refresh
              </button>
            </div>
            <div className="stats-grid telemetry-stats">
              <div className="stat-card"><div className="stat-icon blue"><Activity size={18} /></div><div className="stat-copy"><span>Requests logged</span><strong>{metrics?.summary?.requests ?? 0}</strong></div></div>
              <div className="stat-card"><div className="stat-icon green"><Zap size={18} /></div><div className="stat-copy"><span>Average response</span><strong>{metrics?.summary?.average_latency_ms == null ? '—' : `${metrics.summary.average_latency_ms} ms`}</strong></div></div>
              <div className="stat-card"><div className="stat-icon amber"><BarChart3 size={18} /></div><div className="stat-copy"><span>Average throughput</span><strong>{metrics?.summary?.average_tokens_per_second == null ? '—' : `${metrics.summary.average_tokens_per_second} t/s`}</strong></div></div>
              <div className="stat-card"><div className="stat-icon blue"><Cpu size={18} /></div><div className="stat-copy"><span>Successful requests</span><strong>{metrics?.summary?.successful ?? 0}</strong></div></div>
            </div>
            <p className="muted">
              Approximate token counters: {metrics?.summary?.input_tokens ?? 0} input / {metrics?.summary?.output_tokens ?? 0} output. Hardware snapshot: {system?.ram_available_gb ?? '—'} GB RAM available · {system?.gpu_vram_gb ?? '—'} GB GPU memory.
            </p>
            <div className="inference-event-list">
              {(metrics?.events || []).map((event) => (
                <div className="inference-event" key={event.id}>
                  <span className={`pill ${event.success ? 'good' : 'bad'}`}>{event.success ? 'Success' : 'Failed'}</span>
                  <b>{event.purpose.replaceAll('_', ' ')}</b>
                  <span>{event.provider_type} · {event.model_id || 'unknown model'}</span>
                  <small>{event.latency_ms == null ? '—' : `${event.latency_ms} ms`}{event.tokens_per_second == null ? '' : ` · ${event.tokens_per_second} tokens/s`} · {new Date(event.created_at).toLocaleString()}</small>
                  {event.error && <small className="provider-error">{event.error}</small>}
                </div>
              ))}
              {!metrics?.events?.length && <div className="empty-state">No inference events logged yet. Run a local inference or benchmark.</div>}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
