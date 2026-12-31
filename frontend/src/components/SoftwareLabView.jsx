import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Download,
  FolderOpen,
  PackageSearch,
  Play,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  UploadCloud,
} from 'lucide-react';
import {
  explainScan,
  fetchLabTargets,
  reportUrl,
  runCodeScan,
  runCodeFilesScan,
  runSoftwareZipScan,
} from '../api';
import { SeverityBadge } from './SeverityBadge';
import { ProjectWorkspaceView } from './ProjectWorkspaceView';

const SOURCE_EXTENSIONS = new Set([
  '.py', '.js', '.jsx', '.ts', '.tsx', '.json', '.yaml', '.yml', '.toml', '.ini',
  '.cfg', '.env', '.sh', '.ps1', '.bat', '.php', '.java', '.go', '.rs', '.rb',
  '.cs', '.xml', '.properties', '.txt', '.gradle', '.sql',
]);

function isSupportedSourceFile(file) {
  const name = file.name.toLowerCase();
  const dot = name.lastIndexOf('.');
  return name === '.env' || SOURCE_EXTENSIONS.has(dot >= 0 ? name.slice(dot) : '');
}

export function SoftwareLabView({
  mode,
  activeModel,
  ollamaUrl,
  onScanCreated,
  onSelectFinding,
  onGoToFindingsCve,
}) {
  const [tab, setTab] = useState('zip');
  const [zipFile, setZipFile] = useState(null);
  const [zipAuthorized, setZipAuthorized] = useState(false);
  const [sourceFiles, setSourceFiles] = useState([]);
  const [sourceProjectName, setSourceProjectName] = useState('Uploaded source files');
  const [codeSamples, setCodeSamples] = useState([]);
  const [selectedSampleId, setSelectedSampleId] = useState('');
  const [customName, setCustomName] = useState('Custom Code Snippet');
  const [customFilename, setCustomFilename] = useState('snippet.ts');
  const [customCode, setCustomCode] = useState('');
  const [codeAuthorized, setCodeAuthorized] = useState(true);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    fetchLabTargets()
      .then((d) => {
        const list = d.targets || [];
        setCodeSamples(list);
        if (list.length > 0) {
          setSelectedSampleId(list[0].id);
          setCustomName(list[0].name);
          setCustomFilename(list[0].filename);
          setCustomCode(list[0].code);
        }
      })
      .catch(() => {});
  }, []);

  function selectSample(targetObj) {
    setSelectedSampleId(targetObj.id);
    setCustomName(targetObj.name);
    setCustomFilename(targetObj.filename);
    setCustomCode(targetObj.code);
  }

  async function handleZipScan(e) {
    e.preventDefault();
    if (!zipFile || !zipAuthorized) return;
    setError('');
    setBusy('zip');
    try {
      const data = await runSoftwareZipScan(zipFile, zipAuthorized);
      setResult(data);
      onScanCreated?.(data);
    } catch (err) {
      setError(err.message || 'Software ZIP scan failed');
    } finally {
      setBusy('');
    }
  }

  async function handleCodeScan() {
    if (!customCode.trim() || !codeAuthorized) return;
    setError('');
    setBusy('code');
    try {
      const data = await runCodeScan({
        targetId: selectedSampleId || null,
        name: customName,
        filename: customFilename,
        code: customCode,
        authorized: codeAuthorized,
      });
      setResult(data);
      onScanCreated?.(data);
    } catch (err) {
      setError(err.message || 'Code scan failed');
    } finally {
      setBusy('');
    }
  }

  async function handleSourceFilesScan() {
    const supportedFiles = sourceFiles.filter(isSupportedSourceFile);
    if (!supportedFiles.length) {
      setError('Choose at least one supported source file or a folder containing supported source files.');
      return;
    }
    if (supportedFiles.length > 50) {
      setError('Select no more than 50 source files per scan.');
      return;
    }
    if (supportedFiles.some((file) => file.size > 1024 * 1024)) {
      setError('Each selected source file must be 1 MB or smaller. Use a ZIP archive for larger projects.');
      return;
    }
    if (supportedFiles.reduce((sum, file) => sum + file.size, 0) > 5 * 1024 * 1024) {
      setError('Selected source files exceed the 5 MB combined upload limit.');
      return;
    }
    if (!codeAuthorized) {
      setError('Confirm authorization before inspecting uploaded files.');
      return;
    }

    setError('');
    setBusy('files');
    try {
      const files = await Promise.all(supportedFiles.map(async (file) => ({
        filename: file.webkitRelativePath || file.name,
        code: await file.text(),
      })));
      const tooLong = files.find((file) => file.code.length > 250_000);
      if (tooLong) {
        throw new Error(`${tooLong.filename} exceeds the 250,000-character per-file inspection limit.`);
      }
      if (files.some((file) => !file.code.trim())) {
        throw new Error('Empty source files cannot be scanned; remove them from the selection and try again.');
      }
      const data = await runCodeFilesScan({
        name: sourceProjectName.trim() || 'Uploaded source files',
        files,
        authorized: codeAuthorized,
      });
      setResult(data);
      onScanCreated?.(data);
    } catch (err) {
      setError(err.message || 'Source file scan failed');
    } finally {
      setBusy('');
    }
  }

  async function handleExplainResult() {
    if (!result?.id) return;
    setError('');
    setBusy('explain');
    try {
      const res = await explainScan(result.id, {
        model: activeModel || undefined,
        baseUrl: ollamaUrl || undefined,
        mode,
      });
      setResult((prev) => ({ ...prev, ai_analysis: res.explanation, ai_model: res.model }));
    } catch (err) {
      setError(err.message || 'Ollama explanation failed');
    } finally {
      setBusy('');
    }
  }

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            <span /> {mode === 'simple' ? 'SAFE SOURCE CODE CHECKER' : 'STATIC ZIP & SOURCE CODE AUDITOR'}
          </div>
          <h1>Software &amp; Code Scanner</h1>
          <p>
            {mode === 'simple'
              ? 'Upload a project ZIP, individual source files, or a folder to check for risky patterns—uploaded code is never executed.'
              : 'Inspect bounded ZIP archives, selected files or folders, and individual snippets using static rules only.'}
          </p>
        </div>
        <div className="tab-bar" style={{ marginBottom: 0, borderBottom: 0, paddingBottom: 0 }}>
          <button
            type="button"
            className={`tab-btn ${tab === 'zip' ? 'active' : ''}`}
            onClick={() => setTab('zip')}
          >
            <PackageSearch size={14} /> ZIP Archive Scanner
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'code' ? 'active' : ''}`}
            onClick={() => setTab('code')}
          >
            <Code2 size={14} /> Files, Folder &amp; Snippet Inspector
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'projects' ? 'active' : ''}`}
            onClick={() => setTab('projects')}
          >
            <FolderOpen size={14} /> Project Workspaces
          </button>
        </div>
      </div>

      {tab === 'projects' ? (
        <ProjectWorkspaceView
          onScanCreated={onScanCreated}
          onSelectFinding={onSelectFinding}
        />
      ) : tab === 'zip' ? (
        <form className="panel" onSubmit={handleZipScan}>
          <div className="panel-head">
            <div>
              <h3>Upload software source package (.zip)</h3>
              <p>Files are inspected strictly in memory (max 20 MB / 500 files). Uploaded code is never extracted or run.</p>
            </div>
          </div>
          <label className="upload-zone">
            <UploadCloud size={26} color="#67e8f9" />
            <b style={{ fontSize: 13 }}>{zipFile ? zipFile.name : 'Choose a .zip source-code archive'}</b>
            <span style={{ fontSize: 11, color: '#8395ad' }}>
              Scans Python, JS/TS, Go, Java, Rust, PHP, YAML/JSON/TOML &amp; discovers requirements.txt / package.json
            </span>
            <input
              type="file"
              accept=".zip,application/zip"
              onChange={(e) => setZipFile(e.target.files?.[0] || null)}
            />
          </label>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 14, flexWrap: 'wrap', gap: 12 }}>
            <label className="authorization">
              <input
                type="checkbox"
                checked={zipAuthorized}
                onChange={(e) => setZipAuthorized(e.target.checked)}
              />
              I own this software archive or have authorization to inspect it.
            </label>
            <button type="submit" className="btn btn-scan" disabled={!zipFile || !zipAuthorized || !!busy}>
              {busy === 'zip' ? <RefreshCw size={15} className="spin" /> : <PackageSearch size={15} />}
              {busy === 'zip' ? 'Inspecting…' : 'Scan ZIP package'}
            </button>
          </div>
        </form>
      ) : (
        <div className="two-col">
          <div className="panel">
            <div className="panel-head">
              <div>
                <h3>Why use the code snippet inspector?</h3>
                <p>Quickly check a small, focused piece of code without uploading a whole project.</p>
              </div>
            </div>
            <p style={{ fontSize: 12, color: '#9ab0c7', lineHeight: 1.55, marginTop: 0 }}>
              It applies deterministic static rules and shows matching lines, evidence, and suggested fixes. It does not
              execute code or prove a vulnerability is exploitable. Use it to review a function or short file; choose the
              ZIP or folder upload for a larger project.
            </p>
            <div className="panel-head" style={{ marginTop: 18 }}>
              <div>
                <h3>Sample code targets with seeded risky patterns</h3>
                <p>Select a sample or paste your own snippet</p>
              </div>
            </div>
            <div style={{ display: 'grid', gap: 10 }}>
              {codeSamples.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => selectSample(t)}
                  className="panel"
                  style={{
                    textAlign: 'left',
                    padding: 13,
                    marginTop: 0,
                    background: selectedSampleId === t.id ? '#11253a' : '#09111d',
                    borderColor: selectedSampleId === t.id ? '#22c5dd' : '#1d2a3d',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                    <b style={{ fontSize: 13, color: '#eef6ff' }}>{t.name}</b>
                    <span className="pill">{t.difficulty}</span>
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: '#7dd3fc', marginTop: 4 }}>
                    {t.filename} · {t.expected_issue_count} seeded issues
                  </div>
                  <p style={{ margin: '6px 0 0', fontSize: 11.5, color: '#8ea1b9', lineHeight: 1.45 }}>
                    {t.description}
                  </p>
                </button>
              ))}
            </div>
          </div>

          <div className="panel">
            <label className="authorization" style={{ marginBottom: 12 }}>
              <input
                type="checkbox"
                checked={codeAuthorized}
                onChange={(e) => setCodeAuthorized(e.target.checked)}
              />
              I own or am authorized to inspect these files and code snippets.
            </label>
            <div className="panel-head">
              <div>
                <h3>Upload source files or a folder</h3>
                <p>Select multiple supported files or a project folder. Files are read in memory and scanned without execution.</p>
              </div>
            </div>
            <input
              className="input"
              value={sourceProjectName}
              onChange={(e) => setSourceProjectName(e.target.value)}
              aria-label="Uploaded source scan name"
              placeholder="Scan name"
              style={{ marginBottom: 10 }}
            />
            <div className="two-col">
              <label className="upload-zone">
                <UploadCloud size={23} color="#67e8f9" />
                <b style={{ fontSize: 12 }}>Choose source files</b>
                <span style={{ fontSize: 11, color: '#8395ad' }}>Select one or more files</span>
                <input
                  type="file"
                  multiple
                  accept={[...SOURCE_EXTENSIONS].join(',')}
                  onChange={(e) => setSourceFiles(Array.from(e.target.files || []))}
                />
              </label>
              <label className="upload-zone">
                <UploadCloud size={23} color="#67e8f9" />
                <b style={{ fontSize: 12 }}>Choose a folder</b>
                <span style={{ fontSize: 11, color: '#8395ad' }}>Supported source files only are scanned</span>
                <input
                  type="file"
                  multiple
                  webkitdirectory=""
                  directory=""
                  onChange={(e) => setSourceFiles(Array.from(e.target.files || []))}
                />
              </label>
            </div>
            {sourceFiles.length > 0 && (
              <p style={{ fontSize: 11, color: '#9ab0c7', margin: '9px 0' }}>
                {sourceFiles.filter(isSupportedSourceFile).length} supported of {sourceFiles.length} selected
                {sourceFiles.length > sourceFiles.filter(isSupportedSourceFile).length
                  ? ` · ${sourceFiles.length - sourceFiles.filter(isSupportedSourceFile).length} unsupported file(s) will be skipped`
                  : ''}
              </p>
            )}
            <button
              type="button"
              className="btn btn-outline"
              style={{ marginTop: 4 }}
              disabled={!sourceFiles.some(isSupportedSourceFile) || !codeAuthorized || !!busy}
              onClick={handleSourceFilesScan}
            >
              {busy === 'files' ? <RefreshCw size={14} className="spin" /> : <PackageSearch size={14} />}
              {busy === 'files' ? 'Scanning files…' : 'Scan selected files'}
            </button>

            <div className="panel-head" style={{ marginTop: 20 }}>
              <div>
                <h3>Code snippet inspector</h3>
                <p>Paste a small snippet or inspect one of the sample targets below.</p>
              </div>
            </div>
            <div className="panel-head">
              <div>
                <h3>Static code snippet inspector</h3>
                <p>Line-by-line deterministic regex rules — never executed</p>
              </div>
              <button
                type="button"
                className="btn btn-scan btn-sm"
                disabled={!customCode.trim() || !codeAuthorized || !!busy}
                onClick={handleCodeScan}
              >
                {busy === 'code' ? <RefreshCw size={14} className="spin" /> : <Play size={14} />}
                {busy === 'code' ? 'Scanning…' : 'Run static scan'}
              </button>
            </div>
            <div className="two-col" style={{ marginBottom: 10 }}>
              <input
                className="input"
                value={customName}
                onChange={(e) => setCustomName(e.target.value)}
                placeholder="Target name"
              />
              <input
                className="input mono"
                value={customFilename}
                onChange={(e) => setCustomFilename(e.target.value)}
                placeholder="Filename"
              />
            </div>
            <textarea
              className="textarea mono"
              rows={13}
              value={customCode}
              onChange={(e) => {
                setSelectedSampleId('');
                setCustomCode(e.target.value);
              }}
              placeholder="Paste source code to inspect..."
            />
          </div>
        </div>
      )}

      {error && (
        <div className="notice">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="panel" style={{ marginTop: 15 }}>
          <div className="panel-head">
            <div>
              <h3>Static inspection results · {result.target || result.filename}</h3>
              <p>
                Scan #{result.id} · {result.findings?.length || 0} finding(s)
                {result.file_count != null ? ` · ${result.file_count} files inspected` : ''}
                {result.parsed_dependencies?.length
                  ? ` · ${result.parsed_dependencies.length} dependencies extracted`
                  : ''}
              </p>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {result.parsed_dependencies?.length > 0 && (
                <button type="button" className="btn btn-outline btn-sm" onClick={onGoToFindingsCve}>
                  Check Package CVEs
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!!busy}
                onClick={handleExplainResult}
              >
                {busy === 'explain' ? <RefreshCw size={13} className="spin" /> : <Sparkles size={13} />}
                Explain with Ollama
              </button>
              {result.id && (
                <a className="btn btn-outline btn-sm" href={reportUrl(result.id, 'pdf')} target="_blank" rel="noreferrer">
                  <Download size={13} /> PDF
                </a>
              )}
            </div>
          </div>

          {result.findings?.length > 0 && (
            <div className="notice info" style={{ marginTop: 12 }}>
              <span>
                Static code-pattern matches are <b>potential vulnerabilities</b>, not confirmed exploitability.
                Archive properties are labeled as observations; review every result in context.
              </span>
            </div>
          )}

          {result.findings?.length === 0 ? (
            <div className="empty-state">
              <CheckCircle2 size={18} color="#34d399" /> No static rules matched. A clean check does not prove safety.
            </div>
          ) : (
            result.findings.map((f, idx) => (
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
                    {' '}
                    {f.rule_id} · {f.asset}
                    {f.line_number ? `:${f.line_number}` : ''} · {f.evidence}
                  </small>
                </div>
                <SeverityBadge value={f.severity} />
              </div>
            ))
          )}

          {result.ai_analysis && (
            <pre className="code-box" style={{ marginTop: 14 }}>
              {result.ai_analysis}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
