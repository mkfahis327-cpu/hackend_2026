export const API_BASE = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/+$/, '');

async function request(path, options = {}) {
  const headers = options.body instanceof FormData
    ? options.headers || {}
    : { 'Content-Type': 'application/json', ...(options.headers || {}) };
  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json')
    ? await res.json().catch(() => ({}))
    : await res.text().catch(() => '');
  if (!res.ok) {
    const detail = typeof data === 'object' && data !== null ? (data.detail || data.error) : data;
    throw new Error(detail || `Request failed (${res.status})`);
  }
  return data;
}

export function fetchHealth() {
  return request('/api/health');
}

export function fetchSystemCompatibility() {
  return request('/api/system/compatibility');
}

export function runWebsiteScan(url, authorized, includeExternalOsint = false) {
  return request('/api/scan', {
    method: 'POST',
    body: JSON.stringify({
      url,
      authorized,
      include_external_osint: includeExternalOsint,
    }),
  });
}

export function runSoftwareZipScan(file, authorized) {
  const form = new FormData();
  form.append('file', file);
  form.append('authorized', authorized ? 'true' : 'false');
  return request('/api/software-scans', { method: 'POST', body: form });
}

export function fetchLabTargets() {
  return request('/api/lab/targets');
}

export function fetchLabThreats() {
  return request('/api/lab/threats');
}

export function createLabThreat(payload) {
  return request('/api/lab/threats', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function deleteLabThreat(dbId) {
  return request(`/api/lab/threats/${dbId}`, { method: 'DELETE' });
}

export function runCodeScan({ targetId, name, filename, code, authorized }) {
  return request('/api/scans/code', {
    method: 'POST',
    body: JSON.stringify({
      target_id: targetId || null,
      name,
      filename,
      code,
      authorized,
    }),
  });
}

export function runCodeFilesScan({ name, files, authorized }) {
  return request('/api/scans/files', {
    method: 'POST',
    body: JSON.stringify({ name, files, authorized }),
  });
}

export function fetchProjects() {
  return request('/api/projects');
}

export function createProject({ name, files, authorized }) {
  return request('/api/projects', {
    method: 'POST',
    body: JSON.stringify({ name, files, authorized }),
  });
}

export function createProjectFromZip(file, name, authorized) {
  const form = new FormData();
  form.append('file', file);
  form.append('name', name);
  form.append('authorized', authorized ? 'true' : 'false');
  return request('/api/projects/zip', { method: 'POST', body: form });
}

export function fetchProject(projectId) {
  return request(`/api/projects/${encodeURIComponent(projectId)}`);
}

export function fetchProjectFiles(projectId) {
  return request(`/api/projects/${encodeURIComponent(projectId)}/files`);
}

export function fetchProjectFile(projectId, path) {
  const params = new URLSearchParams({ path });
  return request(`/api/projects/${encodeURIComponent(projectId)}/file?${params.toString()}`);
}

export function scanProject(projectId, authorized) {
  return request(`/api/projects/${encodeURIComponent(projectId)}/scan`, {
    method: 'POST',
    body: JSON.stringify({ authorized }),
  });
}

export function deleteProject(projectId) {
  return request(`/api/projects/${encodeURIComponent(projectId)}`, { method: 'DELETE' });
}

export function fetchProjectPatches(projectId) {
  return request(`/api/projects/${encodeURIComponent(projectId)}/patches`);
}

export function createProjectPatch(projectId, payload) {
  return request(`/api/projects/${encodeURIComponent(projectId)}/patches`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function reviewProjectPatch(projectId, patchId, decision) {
  return request(
    `/api/projects/${encodeURIComponent(projectId)}/patches/${encodeURIComponent(patchId)}/${encodeURIComponent(decision)}`,
    { method: 'POST' },
  );
}

export function checkOpenCodeHealth() {
  return request('/api/opencode/health');
}

export function fetchProjectOpenCodeSessions(projectId) {
  return request(`/api/projects/${encodeURIComponent(projectId)}/opencode-sessions`);
}

export function investigateWithOpenCode(payload) {
  return request('/api/opencode/investigate', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchOpenCodeSession(sessionId) {
  return request(`/api/opencode/sessions/${encodeURIComponent(sessionId)}`);
}

export function fetchOpenCodePermissions(sessionId) {
  return request(`/api/opencode/sessions/${encodeURIComponent(sessionId)}/permissions`);
}

export function respondOpenCodePermission(sessionId, permissionId, response) {
  return request(
    `/api/opencode/sessions/${encodeURIComponent(sessionId)}/permissions/${encodeURIComponent(permissionId)}`,
    { method: 'POST', body: JSON.stringify({ response }) },
  );
}

export function fetchScans(limit = 50, scanType = '') {
  const params = new URLSearchParams({ limit: String(limit) });
  if (scanType) params.set('scan_type', scanType);
  return request(`/api/scans?${params.toString()}`);
}

export function fetchScanDetail(scanId) {
  return request(`/api/scans/${scanId}`);
}

export function fetchScanComparison(scanId) {
  return request(`/api/scans/${scanId}/comparison`);
}

export function deleteScan(scanId) {
  return request(`/api/scans/${scanId}`, { method: 'DELETE' });
}

export function fetchFindings({ scanId, severity, status, source, search } = {}) {
  const params = new URLSearchParams();
  if (scanId) params.set('scan_id', String(scanId));
  if (severity && severity !== 'all') params.set('severity', severity);
  if (status && status !== 'all') params.set('status', status);
  if (source && source !== 'all') params.set('source', source);
  if (search) params.set('search', search);
  return request(`/api/findings?${params.toString()}`);
}

export function updateFindingStatus(findingId, status) {
  return request(`/api/findings/${findingId}`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
}

export function fetchCveCorrelation(scanId) {
  const qs = scanId ? `?scan_id=${encodeURIComponent(String(scanId))}` : '';
  return request(`/api/cve/correlate${qs}`);
}

export function searchNvdCves(query, limit = 8) {
  return request('/api/cve/search', {
    method: 'POST',
    body: JSON.stringify({ query, limit }),
  });
}

export function checkOsvDependencies(packages) {
  return request('/api/cve/osv', {
    method: 'POST',
    body: JSON.stringify({ packages }),
  });
}

export function explainScan(scanId, { model, baseUrl, mode = 'simple', temperature = 0.2, maxTokens = 1024 } = {}) {
  return request('/api/ai/explain', {
    method: 'POST',
    body: JSON.stringify({
      scan_id: scanId,
      model: model || undefined,
      base_url: baseUrl || undefined,
      mode,
      temperature,
      max_tokens: maxTokens,
    }),
  });
}

export function analyzeSingleFinding({
  scanId,
  findingId,
  finding,
  model,
  baseUrl,
  providerType,
  role = 'security_analyst',
  temperature = 0.2,
  maxTokens = 768,
}) {
  return request('/api/ai/analyze-finding', {
    method: 'POST',
    body: JSON.stringify({
      scan_id: scanId || undefined,
      finding_id: findingId || undefined,
      finding,
      model: model || undefined,
      base_url: baseUrl || undefined,
      provider_type: providerType || 'ollama',
      role,
      temperature,
      max_tokens: maxTokens,
    }),
  });
}

export function fetchAiRoleAssignments() {
  return request('/api/ai/roles');
}

export function saveAiRoleAssignment(role, assignment) {
  return request(`/api/ai/roles/${encodeURIComponent(role)}`, {
    method: 'POST',
    body: JSON.stringify(assignment),
  });
}

export function deleteAiRoleAssignment(role) {
  return request(`/api/ai/roles/${encodeURIComponent(role)}`, { method: 'DELETE' });
}

export function runModelBenchmark(payload) {
  return request('/api/ai/benchmarks', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchModelBenchmarks(limit = 30) {
  return request(`/api/ai/benchmarks?limit=${encodeURIComponent(String(limit))}`);
}

export function fetchAiMetrics(limit = 100) {
  return request(`/api/ai/metrics?limit=${encodeURIComponent(String(limit))}`);
}

export function fetchAiModels(baseUrl) {
  const qs = baseUrl ? `?base_url=${encodeURIComponent(baseUrl)}` : '';
  return request(`/api/ai/models${qs}`);
}

export function testLocalProvider(payload) {
  return request('/api/ai/providers/test', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function runAiChat(payload) {
  return request('/api/ai/chat', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchHfModels({ search = 'qwen2.5-coder', author = '', pipelineTag = 'text-generation', sort = 'downloads', limit = 18, gguf = true } = {}) {
  const params = new URLSearchParams({
    search,
    author,
    pipeline_tag: pipelineTag,
    sort,
    limit: String(limit),
    gguf: gguf ? 'true' : 'false',
  });
  return request(`/api/huggingface/models?${params.toString()}`);
}

export function fetchHfModelDetail(modelId) {
  const safePath = modelId.split('/').map(encodeURIComponent).join('/');
  return request(`/api/huggingface/models/${safePath}`);
}

export function reportUrl(scanId, ext = 'pdf') {
  return `${API_BASE}/api/reports/${scanId}.${ext}`;
}
