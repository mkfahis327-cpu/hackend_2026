import React, { useEffect, useMemo, useState } from 'react';
import {
  Bot,
  Check,
  FileCode2,
  FileDiff,
  FolderOpen,
  Play,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import {
  checkOpenCodeHealth,
  createProject,
  createProjectFromZip,
  createProjectPatch,
  deleteProject,
  fetchOpenCodePermissions,
  fetchOpenCodeSession,
  fetchProject,
  fetchProjectFile,
  fetchProjects,
  fetchProjectOpenCodeSessions,
  investigateWithOpenCode,
  reviewProjectPatch,
  respondOpenCodePermission,
  scanProject,
} from '../api';
import { SeverityBadge } from './SeverityBadge';

const SOURCE_EXTENSIONS = new Set([
  '.py', '.js', '.jsx', '.ts', '.tsx', '.json', '.yaml', '.yml', '.toml', '.ini',
  '.cfg', '.env', '.sh', '.ps1', '.bat', '.php', '.java', '.go', '.rs', '.rb',
  '.cs', '.xml', '.properties', '.txt', '.gradle', '.sql',
]);
const READ_ONLY_PERMISSIONS = new Set(['read', 'glob', 'grep', 'list', 'codesearch']);

function isSourceFile(file) {
  const name = file.name.toLowerCase();
  const dot = name.lastIndexOf('.');
  return name === '.env' || SOURCE_EXTENSIONS.has(dot >= 0 ? name.slice(dot) : '');
}

function projectErrorMessage(error, fallback) {
  return error?.message || fallback;
}

export function ProjectWorkspaceView({ onScanCreated, onSelectFinding }) {
  const [projects, setProjects] = useState([]);
  const [project, setProject] = useState(null);
  const [projectName, setProjectName] = useState('');
  const [sourceFiles, setSourceFiles] = useState([]);
  const [zipFile, setZipFile] = useState(null);
  const [authorizedUpload, setAuthorizedUpload] = useState(false);
  const [authorizedScan, setAuthorizedScan] = useState(false);
  const [authorizedAgent, setAuthorizedAgent] = useState(false);
  const [selectedFile, setSelectedFile] = useState('');
  const [fileData, setFileData] = useState(null);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [proposedContent, setProposedContent] = useState('');
  const [patchExplanation, setPatchExplanation] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [patches, setPatches] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [agentSession, setAgentSession] = useState(null);
  const [permissions, setPermissions] = useState([]);
  const [openCodeHealth, setOpenCodeHealth] = useState(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const findings = scanResult?.findings || [];
  const openCodeStatus = openCodeHealth?.connected ? 'Connected' : 'Unavailable';

  async function loadProject(projectId) {
    if (!projectId) {
      setProject(null);
      setSelectedFile('');
      setFileData(null);
      setPatches([]);
      setSessions([]);
      setAgentSession(null);
      return;
    }
    setBusy('project');
    setError('');
    try {
      const [record, sessionData] = await Promise.all([
        fetchProject(projectId),
        fetchProjectOpenCodeSessions(projectId),
      ]);
      setProject(record);
      setPatches(record.patches || []);
      const sessionItems = sessionData.items || [];
      setSessions(sessionItems);
      setAgentSession(sessionItems[0] ? { ...sessionItems[0], status: 'busy' } : null);
      setPermissions([]);
      const firstPath = record.files?.[0]?.path || '';
      setSelectedFile(firstPath);
      if (firstPath) {
        const content = await fetchProjectFile(projectId, firstPath);
        setFileData(content);
        setProposedContent(content.content);
      } else {
        setFileData(null);
        setProposedContent('');
      }
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Unable to load project.'));
    } finally {
      setBusy('');
    }
  }

  async function loadProjects(preferredId) {
    try {
      const data = await fetchProjects();
      const items = data.items || [];
      setProjects(items);
      const selectedId = preferredId || project?.id || items[0]?.id || '';
      if (selectedId && items.some((item) => item.id === selectedId)) {
        await loadProject(selectedId);
      } else {
        await loadProject('');
      }
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Unable to load managed projects.'));
    }
  }

  useEffect(() => {
    loadProjects();
    checkOpenCodeHealth()
      .then(setOpenCodeHealth)
      .catch((requestError) => setError(projectErrorMessage(requestError, 'Unable to check OpenCode status.')));
  }, []);

  useEffect(() => {
    if (!agentSession?.id || agentSession.status === 'idle') return undefined;
    let active = true;
    async function pollSession() {
      try {
        const [response, permissionData] = await Promise.all([
          fetchOpenCodeSession(agentSession.id),
          fetchOpenCodePermissions(agentSession.id),
        ]);
        if (!active) return;
        setAgentSession((current) => current?.id === response.session_id ? { ...current, ...response } : current);
        setPermissions(permissionData.items || []);
      } catch (requestError) {
        if (active) setError(projectErrorMessage(requestError, 'Unable to refresh the OpenCode session.'));
      }
    }
    pollSession();
    const timer = window.setInterval(pollSession, 3000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [agentSession?.id, agentSession?.status]);

  const currentFileName = useMemo(
    () => project?.files?.find((item) => item.path === selectedFile)?.path || selectedFile,
    [project?.files, selectedFile],
  );

  async function handleUploadFiles() {
    const supported = sourceFiles.filter(isSourceFile);
    if (!projectName.trim()) {
      setError('Enter a project name before uploading.');
      return;
    }
    if (!authorizedUpload) {
      setError('Confirm authorization before storing this source project.');
      return;
    }
    if (!supported.length || supported.length !== sourceFiles.length) {
      setError('Select only supported source files; at least one source file is required.');
      return;
    }
    if (supported.length > 50 || supported.some((file) => file.size > 1024 * 1024)
      || supported.reduce((total, file) => total + file.size, 0) > 5 * 1024 * 1024) {
      setError('Project uploads allow up to 50 files, 1 MB per file, and 5 MB combined.');
      return;
    }
    setError('');
    setBusy('upload');
    try {
      const files = await Promise.all(supported.map(async (file) => ({
        filename: file.webkitRelativePath || file.name,
        code: await file.text(),
      })));
      const result = await createProject({ name: projectName.trim(), files, authorized: authorizedUpload });
      setSourceFiles([]);
      await loadProjects(result.id);
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Project upload failed.'));
    } finally {
      setBusy('');
    }
  }

  async function handleUploadZip() {
    if (!zipFile || !projectName.trim()) {
      setError('Choose a ZIP archive and enter a project name.');
      return;
    }
    if (!authorizedUpload) {
      setError('Confirm authorization before storing this source project.');
      return;
    }
    if (zipFile.size > 20 * 1024 * 1024) {
      setError('ZIP project uploads are limited to 20 MB compressed.');
      return;
    }
    setError('');
    setBusy('upload');
    try {
      const result = await createProjectFromZip(zipFile, projectName.trim(), authorizedUpload);
      setZipFile(null);
      await loadProjects(result.id);
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Project ZIP upload failed.'));
    } finally {
      setBusy('');
    }
  }

  async function handleSelectProject(projectId) {
    setScanResult(null);
    setSelectedFinding(null);
    setAuthorizedScan(false);
    setAuthorizedAgent(false);
    await loadProject(projectId);
  }

  async function handleSelectFile(filePath) {
    if (!project) return;
    setError('');
    setBusy('file');
    try {
      const data = await fetchProjectFile(project.id, filePath);
      setSelectedFile(filePath);
      setFileData(data);
      setProposedContent(data.content);
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Unable to open source file.'));
    } finally {
      setBusy('');
    }
  }

  async function handleScanProject() {
    if (!project || !authorizedScan) {
      setError('Confirm authorization before scanning this project.');
      return;
    }
    setError('');
    setBusy('scan');
    try {
      const result = await scanProject(project.id, authorizedScan);
      setScanResult(result);
      setSelectedFinding(null);
      onScanCreated?.(result);
      await loadProjects(project.id);
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Project scan failed.'));
    } finally {
      setBusy('');
    }
  }

  async function handleDeleteProject() {
    if (!project || !window.confirm(`Delete the managed copy of "${project.name}" and its patches?`)) return;
    setError('');
    setBusy('delete');
    try {
      await deleteProject(project.id);
      setScanResult(null);
      setSelectedFinding(null);
      await loadProjects();
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Unable to delete project.'));
    } finally {
      setBusy('');
    }
  }

  async function handleSelectFinding(finding) {
    setSelectedFinding(finding);
    setPatchExplanation(finding.fix || '');
    if (!finding.asset) return;
    await handleSelectFile(finding.asset);
  }

  async function handleCreatePatch() {
    if (!project || !fileData || !selectedFinding) {
      setError('Select a finding and its project file before proposing a patch.');
      return;
    }
    setError('');
    setBusy('patch');
    try {
      await createProjectPatch(project.id, {
        file_path: fileData.path,
        original_content: fileData.content,
        proposed_content: proposedContent,
        explanation: patchExplanation.trim() || 'User-proposed remediation for the selected finding.',
        finding_id: selectedFinding.id > 0 ? selectedFinding.id : undefined,
      });
      await loadProjects(project.id);
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Unable to create patch proposal.'));
    } finally {
      setBusy('');
    }
  }

  async function handlePatchDecision(patchId, decision) {
    if (!project) return;
    const message = decision === 'approve'
      ? 'Apply this reviewed patch to the managed project copy?'
      : decision === 'revert'
        ? 'Revert this patch? This only succeeds if the file has not changed since approval.'
        : 'Reject this patch proposal?';
    if (!window.confirm(message)) return;
    setError('');
    setBusy(`patch-${patchId}`);
    try {
      await reviewProjectPatch(project.id, patchId, decision);
      await loadProjects(project.id);
      if (selectedFile) await handleSelectFile(selectedFile);
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Patch review failed.'));
    } finally {
      setBusy('');
    }
  }

  async function handleInvestigate() {
    if (!project || !selectedFinding || !authorizedAgent) {
      setError('Select a finding and explicitly authorize the local OpenCode agent to read the project.');
      return;
    }
    if (!openCodeHealth?.connected) {
      setError('OpenCode is unavailable. Start its local server and refresh the status.');
      return;
    }
    setError('');
    setBusy('agent');
    try {
      const result = await investigateWithOpenCode({
        project_id: project.id,
        finding_title: selectedFinding.title,
        rule_id: selectedFinding.rule_id || '',
        severity: selectedFinding.severity || 'Info',
        file_path: selectedFinding.asset || '',
        line_number: selectedFinding.line_number || null,
        evidence: selectedFinding.evidence || '',
        explanation: selectedFinding.detail || '',
        recommended_fix: selectedFinding.fix || '',
        authorized: authorizedAgent,
      });
      setAgentSession({ ...result, status: 'busy', response: null });
      setSessions((items) => [result, ...items.filter((item) => item.id !== result.id)]);
      setPermissions([]);
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'OpenCode investigation failed.'));
    } finally {
      setBusy('');
    }
  }

  async function handlePermission(permission, response) {
    if (!agentSession?.id) return;
    const action = String(permission.permission || permission.action || '').toLowerCase();
    if (response === 'once' && !READ_ONLY_PERMISSIONS.has(action)) {
      setError('Write and command permissions are blocked for investigations.');
      return;
    }
    setError('');
    setBusy(`permission-${permission.id}`);
    try {
      await respondOpenCodePermission(agentSession.id, permission.id, response);
      const result = await fetchOpenCodePermissions(agentSession.id);
      setPermissions(result.items || []);
    } catch (requestError) {
      setError(projectErrorMessage(requestError, 'Unable to respond to permission request.'));
    } finally {
      setBusy('');
    }
  }

  return (
    <div className="project-workspace">
      <div className="page-heading">
        <div>
          <div className="eyebrow"><span /> PERSISTENT SOURCE WORKSPACES</div>
          <h1>Project Workspaces</h1>
          <p>Keep an app-managed project copy, scan it without execution, and review proposed fixes before applying them.</p>
        </div>
      </div>

      <section className="panel project-upload-panel">
        <div className="panel-head">
          <div>
            <h3>Create a managed project copy</h3>
            <p>Source is stored under Secura’s local application data, never executed, and limited to 50 files / 5 MB.</p>
          </div>
          <FolderOpen size={18} />
        </div>
        <input
          className="input"
          value={projectName}
          onChange={(event) => setProjectName(event.target.value)}
          placeholder="Project name"
          aria-label="Project name"
        />
        <div className="project-upload-grid">
          <label className="upload-zone">
            <UploadCloud size={23} />
            <b>Select source files</b>
            <span>Up to 50 files · 5 MB total</span>
            <input
              type="file"
              multiple
              accept={[...SOURCE_EXTENSIONS].join(',')}
              onChange={(event) => setSourceFiles(Array.from(event.target.files || []))}
            />
          </label>
          <label className="upload-zone">
            <UploadCloud size={23} />
            <b>Select a project folder</b>
            <span>Supported source files are stored</span>
            <input
              type="file"
              multiple
              webkitdirectory=""
              directory=""
              onChange={(event) => setSourceFiles(Array.from(event.target.files || []))}
            />
          </label>
          <label className="upload-zone">
            <UploadCloud size={23} />
            <b>{zipFile?.name || 'Select a source ZIP'}</b>
            <span>ZIP up to 20 MB compressed</span>
            <input
              type="file"
              accept=".zip,application/zip"
              onChange={(event) => setZipFile(event.target.files?.[0] || null)}
            />
          </label>
        </div>
        <label className="authorization">
          <input
            type="checkbox"
            checked={authorizedUpload}
            onChange={(event) => setAuthorizedUpload(event.target.checked)}
          />
          I own or am authorized to store and inspect this source project.
        </label>
        <div className="project-upload-actions">
          <span className="muted">
            {sourceFiles.length ? `${sourceFiles.length} source file(s) selected` : 'Code is stored locally for workspace features.'}
          </span>
          <button type="button" className="btn btn-outline" disabled={!!busy || !sourceFiles.length} onClick={handleUploadFiles}>
            {busy === 'upload' && sourceFiles.length ? <RefreshCw size={14} className="spin" /> : <FolderOpen size={14} />}
            Create from files
          </button>
          <button type="button" className="btn btn-scan" disabled={!!busy || !zipFile} onClick={handleUploadZip}>
            {busy === 'upload' && zipFile ? <RefreshCw size={14} className="spin" /> : <UploadCloud size={14} />}
            Create from ZIP
          </button>
        </div>
      </section>

      {error && <div className="notice project-error" role="alert">{error}</div>}

      <section className="panel project-selector-panel">
        <div className="panel-head">
          <div>
            <h3>Managed projects</h3>
            <p>{projects.length} project(s) stored in the local workspace</p>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => loadProjects(project?.id)}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
        {projects.length > 0 ? (
          <div className="project-selector-row">
            <select
              className="select"
              value={project?.id || ''}
              onChange={(event) => handleSelectProject(event.target.value)}
              aria-label="Select managed project"
            >
              {projects.map((item) => (
                <option key={item.id} value={item.id}>{item.name} · {item.file_count} file(s)</option>
              ))}
            </select>
            {project && (
              <>
                <label className="authorization">
                  <input type="checkbox" checked={authorizedScan} onChange={(event) => setAuthorizedScan(event.target.checked)} />
                  Authorized to scan
                </label>
                <button type="button" className="btn btn-scan" onClick={handleScanProject} disabled={!!busy || !authorizedScan}>
                  {busy === 'scan' ? <RefreshCw size={14} className="spin" /> : <Play size={14} />}
                  Scan project
                </button>
                <button type="button" className="btn btn-ghost btn-sm" onClick={handleDeleteProject} disabled={!!busy}>
                  <Trash2 size={13} /> Delete copy
                </button>
              </>
            )}
          </div>
        ) : (
          <div className="empty-state">Create a managed project from source files or a ZIP to browse files, scan, and review patches.</div>
        )}
      </section>

      {project && (
        <div className="project-workspace-grid">
          <section className="panel project-files-panel">
            <div className="panel-head">
              <div>
                <h3><FileCode2 size={15} /> {project.name}</h3>
                <p>{project.file_count} source file(s) · {Math.ceil(project.total_bytes / 1024)} KB</p>
              </div>
            </div>
            <div className="project-file-list">
              {(project.files || []).map((file) => (
                <button
                  type="button"
                  key={file.path}
                  className={selectedFile === file.path ? 'selected' : ''}
                  onClick={() => handleSelectFile(file.path)}
                >
                  <FileCode2 size={13} />
                  <span>{file.path}</span>
                  <small>{file.size} B</small>
                </button>
              ))}
            </div>
            {fileData && (
              <div className="project-file-preview">
                <b>{currentFileName}</b>
                <pre className="code-box">{fileData.content}</pre>
              </div>
            )}
          </section>

          <section className="panel project-findings-panel">
            <div className="panel-head">
              <div>
                <h3>Project scan findings</h3>
                <p>{scanResult ? `${scanResult.summary?.total || 0} static match(es) · ${scanResult.file_count} files scanned` : 'Run a project scan to load findings.'}</p>
              </div>
              <ShieldCheck size={17} />
            </div>
            {findings.length ? (
              <div className="project-finding-list">
                {findings.map((finding) => (
                  <div className={`project-finding ${selectedFinding?.id === finding.id ? 'selected' : ''}`} key={finding.id}>
                    <button type="button" className="project-finding-select" onClick={() => handleSelectFinding(finding)}>
                      <SeverityBadge value={finding.severity} />
                      <span>
                        <b>{finding.title}</b>
                        <small>{finding.asset}{finding.line_number ? `:${finding.line_number}` : ''}</small>
                      </span>
                    </button>
                    <button type="button" className="text-button" onClick={() => onSelectFinding?.(finding)}>Details</button>
                  </div>
                ))}
              </div>
            ) : (
              <div className="empty-state">{scanResult ? 'No static matches in the scanned source.' : 'Findings will appear here after scanning.'}</div>
            )}
          </section>

          <section className="panel project-remediation-panel">
            <div className="panel-head">
              <div>
                <h3><FileDiff size={15} /> Human-reviewed patch proposal</h3>
                <p>Review the complete file change; approval updates only this managed project copy.</p>
              </div>
            </div>
            {selectedFinding && fileData ? (
              <>
                <div className="selected-finding-summary">
                  <SeverityBadge value={selectedFinding.severity} />
                  <b>{selectedFinding.title}</b>
                  <small>{fileData.path}</small>
                </div>
                <label className="form-label">Proposed file content</label>
                <textarea
                  className="textarea mono project-proposed-code"
                  value={proposedContent}
                  onChange={(event) => setProposedContent(event.target.value)}
                  aria-label="Proposed file content"
                />
                <label className="form-label">Why this change fixes the finding</label>
                <textarea
                  className="textarea"
                  rows={2}
                  value={patchExplanation}
                  onChange={(event) => setPatchExplanation(event.target.value)}
                  aria-label="Patch explanation"
                />
                <button type="button" className="btn btn-outline" disabled={!!busy} onClick={handleCreatePatch}>
                  {busy === 'patch' ? <RefreshCw size={14} className="spin" /> : <FileDiff size={14} />}
                  Save patch for review
                </button>
              </>
            ) : (
              <div className="empty-state">Select a project finding to load its file and draft a fix.</div>
            )}
            <div className="project-patches">
              <b>Patch history</b>
              {!patches.length && <div className="empty-state">No patch proposals yet.</div>}
              {patches.map((patch) => (
                <article className="project-patch-card" key={patch.id}>
                  <header>
                    <span>{patch.file_path}</span>
                    <span className={`pill ${patch.status === 'approved' ? 'good' : ''}`}>{patch.status}</span>
                  </header>
                  <p>{patch.explanation}</p>
                  <pre className="code-box">{patch.diff || 'No diff available.'}</pre>
                  <div className="project-patch-actions">
                    {patch.status === 'pending' && (
                      <>
                        <button type="button" className="btn btn-primary btn-sm" disabled={!!busy} onClick={() => handlePatchDecision(patch.id, 'approve')}>
                          <Check size={13} /> Review &amp; apply
                        </button>
                        <button type="button" className="btn btn-ghost btn-sm" disabled={!!busy} onClick={() => handlePatchDecision(patch.id, 'reject')}>
                          <X size={13} /> Reject
                        </button>
                      </>
                    )}
                    {patch.status === 'approved' && (
                      <button type="button" className="btn btn-outline btn-sm" disabled={!!busy} onClick={() => handlePatchDecision(patch.id, 'revert')}>
                        Revert applied patch
                      </button>
                    )}
                  </div>
                </article>
              ))}
            </div>
          </section>

          <section className="panel project-opencode-panel">
            <div className="panel-head">
              <div>
                <h3><Bot size={15} /> OpenCode finding investigation</h3>
                <p>Optional local agent · {openCodeStatus}{openCodeHealth?.version ? ` · v${openCodeHealth.version}` : ''}</p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => checkOpenCodeHealth().then(setOpenCodeHealth).catch((requestError) => setError(projectErrorMessage(requestError, 'OpenCode status check failed.')))}
              >
                <RefreshCw size={13} /> Check
              </button>
            </div>
            <p className="muted">
              OpenCode receives this project’s local path and the selected finding. The prompt requests read-only Plan mode; file edits and shell execution are denied.
            </p>
            <label className="authorization">
              <input
                type="checkbox"
                checked={authorizedAgent}
                onChange={(event) => setAuthorizedAgent(event.target.checked)}
              />
              I authorize the local OpenCode service to read this project and finding.
            </label>
            <button type="button" className="btn btn-outline" disabled={!!busy || !selectedFinding || !authorizedAgent || !openCodeHealth?.connected} onClick={handleInvestigate}>
              {busy === 'agent' ? <RefreshCw size={14} className="spin" /> : <Bot size={14} />}
              Investigate selected finding
            </button>
            {sessions.length > 0 && (
              <select
                className="select project-session-select"
                value={agentSession?.id || ''}
                onChange={(event) => {
                  const selected = sessions.find((session) => session.id === event.target.value);
                  setAgentSession(selected ? { ...selected, status: 'busy' } : null);
                }}
                aria-label="Select OpenCode investigation session"
              >
                {sessions.map((session) => (
                  <option key={session.id} value={session.id}>{session.title} · {new Date(session.created_at).toLocaleString()}</option>
                ))}
              </select>
            )}
            {agentSession && (
              <div className="opencode-response">
                <div className="project-session-status">{agentSession.status === 'busy' ? 'Investigation running…' : 'Investigation complete'}</div>
                {agentSession.response
                  ? <pre className="code-box">{agentSession.response}</pre>
                  : <div className="empty-state">Waiting for the local OpenCode response.</div>}
              </div>
            )}
            {permissions.map((permission) => {
              const action = String(permission.permission || permission.action || '').toLowerCase();
              const canAllow = READ_ONLY_PERMISSIONS.has(action);
              return (
                <article className="opencode-permission" key={permission.id}>
                  <b>Permission request: {action || 'unknown action'}</b>
                  <span>{Array.isArray(permission.patterns) ? permission.patterns.join(', ') : permission.resource || ''}</span>
                  <div>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={!!busy || !canAllow}
                      title={canAllow ? 'Allow this read-only request once' : 'Write and command permissions are blocked'}
                      onClick={() => handlePermission(permission, 'once')}
                    >
                      Allow read once
                    </button>
                    <button type="button" className="btn btn-ghost btn-sm" disabled={!!busy} onClick={() => handlePermission(permission, 'reject')}>
                      Reject
                    </button>
                  </div>
                </article>
              );
            })}
          </section>
        </div>
      )}
    </div>
  );
}
