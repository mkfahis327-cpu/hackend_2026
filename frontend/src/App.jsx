import { useEffect, useState } from 'react';
import { Menu, RefreshCw } from 'lucide-react';
import {
  deleteScan,
  fetchAiRoleAssignments,
  explainScan,
  fetchAiModels,
  fetchFindings,
  fetchHealth,
  fetchLabThreats,
  fetchScanDetail,
  fetchScans,
  runWebsiteScan,
  updateFindingStatus,
} from './api';
import { AiModelsView } from './components/AiModelsView';
import { AiControlCenterView } from './components/AiControlCenterView';
import { FindingModal } from './components/FindingModal';
import { FindingsView } from './components/FindingsView';
import { HistoryReportsView } from './components/HistoryReportsView';
import { OverviewView } from './components/OverviewView';
import { HelpDocsView, SettingsView } from './components/SettingsHelpView';
import { Sidebar } from './components/Sidebar';
import { SoftwareLabView } from './components/SoftwareLabView';
import { VulnerabilityLabView } from './components/VulnerabilityLabView';
import { WebsiteScannerView } from './components/WebsiteScannerView';

const SECTION_LABELS = {
  overview: 'Overview',
  website: 'Website scanner',
  lab: 'Vulnerability Lab (Threat Study)',
  software: 'Software & Code',
  findings: 'Findings & CVE Intelligence',
  history: 'History & Reports',
  ai: 'AI & Hugging Face Hub',
  control: 'AI Control Center',
  settings: 'Settings',
  help: 'Help & docs',
};

export default function App() {
  const [active, setActive] = useState('overview');
  const [menuOpen, setMenuOpen] = useState(false);
  const [mode, setMode] = useState(() => {
    try {
      return localStorage.getItem('hackend.mode') || 'simple';
    } catch {
      return 'simple';
    }
  });

  const [target, setTarget] = useState('https://example.com');
  const [authorized, setAuthorized] = useState(false);
  const [includeOsint, setIncludeOsint] = useState(false);
  const [busy, setBusy] = useState(false);
  const [explaining, setExplaining] = useState(false);
  const [error, setError] = useState('');

  const [activeScan, setActiveScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [allFindings, setAllFindings] = useState([]);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [history, setHistory] = useState([]);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [ruleToThreat, setRuleToThreat] = useState({});
  const [selectedThreatId, setSelectedThreatId] = useState('');

  const [ollamaUrl, setOllamaUrl] = useState('http://127.0.0.1:11434');
  const [aiStatus, setAiStatus] = useState({ available: false, model: 'Checking…', models: [] });
  const [activeModel, setActiveModel] = useState('');
  const [roleAssignments, setRoleAssignments] = useState({});

  useEffect(() => {
    try {
      localStorage.setItem('hackend.mode', mode);
    } catch {
      // ignore storage issues
    }
  }, [mode]);

  async function refreshHealth(customUrl) {
    try {
      const info = customUrl
        ? await fetchAiModels(customUrl)
        : (await fetchHealth()).ollama || { available: false, model: 'Ollama offline', models: [] };
      setAiStatus(info);
      if ((!activeModel || customUrl) && info.model && info.model !== 'Ollama offline') {
        setActiveModel(info.model);
      }
    } catch {
      setAiStatus({ available: false, model: 'Backend offline', models: [] });
    }
  }

  async function refreshHistoryAndFindings() {
    setFindingsLoading(true);
    try {
      const [scansRes, findingsRes] = await Promise.all([fetchScans(50), fetchFindings()]);
      setHistory(scansRes.items || []);
      setAllFindings(findingsRes.items || []);
    } catch {
      // Backend may still be booting
    } finally {
      setFindingsLoading(false);
    }
  }

  useEffect(() => {
    refreshHealth();
    refreshHistoryAndFindings();
    fetchLabThreats()
      .then((d) => setRuleToThreat(d.rule_to_threat || {}))
      .catch(() => {});
    fetchAiRoleAssignments()
      .then((data) => setRoleAssignments(data.items || {}))
      .catch((err) => setError(err.message || 'Unable to load model role assignments.'));
  }, []);

  async function handleRunWebsiteScan(e) {
    e?.preventDefault();
    setError('');
    setBusy(true);
    try {
      const data = await runWebsiteScan(target, authorized, includeOsint);
      setActiveScan(data);
      setFindings(data.findings || []);
      await refreshHistoryAndFindings();
    } catch (err) {
      setError(err.message || 'Scan failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyWebsiteFix() {
    if (activeScan?.scan_type !== 'website' || !window.confirm('I confirm I am authorized to re-assess this website. Run a passive verification scan now?')) {
      return;
    }
    setSelectedFinding(null);
    setTarget(activeScan.target);
    setActive('website');
    setError('');
    setBusy(true);
    try {
      const data = await runWebsiteScan(activeScan.target, true, includeOsint);
      setActiveScan(data);
      setFindings(data.findings || []);
      await refreshHistoryAndFindings();
    } catch (err) {
      setError(err.message || 'Verification scan failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleLoadScan(scanId) {
    setError('');
    try {
      const detail = await fetchScanDetail(scanId);
      setActiveScan(detail);
      setFindings(detail.findings || []);
      if (detail.scan_type === 'website') {
        setTarget(detail.target || target);
        setActive('website');
      } else {
        setActive('overview');
      }
    } catch (err) {
      setError(err.message || 'Unable to load scan');
    }
  }

  async function handleSelectReportScan(scanId) {
    try {
      const detail = await fetchScanDetail(scanId);
      setActiveScan(detail);
      setFindings(detail.findings || []);
    } catch {
      // ignore preview error
    }
  }

  async function handleDeleteScan(scanId) {
    try {
      await deleteScan(scanId);
      if (activeScan?.id === scanId) {
        setActiveScan(null);
        setFindings([]);
      }
      await refreshHistoryAndFindings();
    } catch (err) {
      setError(err.message || 'Delete failed');
    }
  }

  async function handleExplainActiveScan() {
    if (!activeScan?.id) return;
    setError('');
    setExplaining(true);
    try {
      const res = await explainScan(activeScan.id, {
        model: activeModel || undefined,
        baseUrl: ollamaUrl || undefined,
        mode,
      });
      setActiveScan((prev) => (prev ? { ...prev, ai_analysis: res.explanation, ai_model: res.model } : prev));
      await refreshHistoryAndFindings();
    } catch (err) {
      setError(err.message || 'Ollama unavailable');
    } finally {
      setExplaining(false);
    }
  }

  async function handleUpdateFindingStatus(findingId, status) {
    try {
      const updated = await updateFindingStatus(findingId, status);
      setFindings((prev) => prev.map((f) => (f.id === findingId ? { ...f, status: updated.status } : f)));
      setAllFindings((prev) => prev.map((f) => (f.id === findingId ? { ...f, status: updated.status } : f)));
      setSelectedFinding((prev) => (prev && prev.id === findingId ? { ...prev, status: updated.status } : prev));
    } catch (err) {
      setError(err.message || 'Status update failed');
    }
  }

  function handleFindingUpdated(findingId, patch) {
    setFindings((prev) => prev.map((f) => (f.id === findingId ? { ...f, ...patch } : f)));
    setAllFindings((prev) => prev.map((f) => (f.id === findingId ? { ...f, ...patch } : f)));
  }

  function handleStudyThreat(ruleId) {
    const threatId = ruleToThreat[ruleId] || '';
    if (threatId) {
      setSelectedThreatId(threatId);
    }
    setActive('lab');
  }

  return (
    <div className="app-shell">
      <Sidebar
        active={active}
        setActive={setActive}
        menuOpen={menuOpen}
        setMenuOpen={setMenuOpen}
        findingsCount={allFindings.length || findings.length}
        aiStatus={aiStatus}
        activeModel={activeModel}
        mode={mode}
        setMode={setMode}
      />

      <main className="main">
        <header className="topbar">
          <div style={{ display: 'flex', alignItems: 'center' }}>
            <button
              type="button"
              className="hamburger"
              onClick={() => setMenuOpen(true)}
              aria-label="Open menu"
            >
              <Menu size={19} />
            </button>
            <div className="crumb">
              <b>{SECTION_LABELS[active] || active}</b>
            </div>
          </div>

          <div className="top-actions">
            <span className={`pill ${mode === 'simple' ? 'good' : ''}`}>
              {mode === 'simple' ? 'Simple Mode (Low Floor)' : 'Advanced Mode (High Ceiling)'}
            </span>
            <span className="system-status">
              <i />
              {aiStatus?.available ? `Ollama · ${activeModel || aiStatus.model}` : 'Passive & Static Engine Ready'}
            </span>
            <button
              type="button"
              className="icon-btn"
              title="Refresh status"
              aria-label="Refresh status"
              onClick={() => {
                refreshHealth();
                refreshHistoryAndFindings();
              }}
            >
              <RefreshCw size={16} />
            </button>
          </div>
        </header>

        <div className="content">
          {active === 'overview' && (
            <OverviewView
              mode={mode}
              target={target}
              setTarget={setTarget}
              authorized={authorized}
              setAuthorized={setAuthorized}
              includeOsint={includeOsint}
              setIncludeOsint={setIncludeOsint}
              busy={busy}
              onRunScan={handleRunWebsiteScan}
              error={error}
              setError={setError}
              activeScan={activeScan}
              findings={activeScan ? findings : allFindings}
              history={history}
              aiStatus={aiStatus}
              activeModel={activeModel}
              onExplainActiveScan={handleExplainActiveScan}
              explaining={explaining}
              onSelectFinding={setSelectedFinding}
              onStudyThreat={handleStudyThreat}
              onNavigate={setActive}
              onLoadScan={handleLoadScan}
            />
          )}

          {active === 'website' && (
            <WebsiteScannerView
              mode={mode}
              target={target}
              setTarget={setTarget}
              authorized={authorized}
              setAuthorized={setAuthorized}
              includeOsint={includeOsint}
              setIncludeOsint={setIncludeOsint}
              busy={busy}
              onRunScan={handleRunWebsiteScan}
              error={error}
              scan={activeScan}
              onSelectFinding={setSelectedFinding}
              onStudyThreat={handleStudyThreat}
              onExplainScan={handleExplainActiveScan}
              explaining={explaining}
              onVerifyFix={handleVerifyWebsiteFix}
            />
          )}

          {active === 'lab' && (
            <VulnerabilityLabView
              mode={mode}
              selectedThreatId={selectedThreatId}
              onClearSelectedThreat={() => setSelectedThreatId('')}
              activeScan={activeScan}
              onGoToScanner={() => setActive('website')}
            />
          )}

          {active === 'software' && (
            <SoftwareLabView
              mode={mode}
              activeModel={activeModel}
              ollamaUrl={ollamaUrl}
              onScanCreated={(data) => {
                setActiveScan(data);
                setFindings(data.findings || []);
                refreshHistoryAndFindings();
              }}
              onSelectFinding={setSelectedFinding}
              onGoToFindingsCve={() => setActive('findings')}
            />
          )}

          {active === 'findings' && (
            <FindingsView
              mode={mode}
              findings={allFindings}
              activeScan={activeScan}
              onRefreshFindings={refreshHistoryAndFindings}
              onUpdateStatus={handleUpdateFindingStatus}
              onSelectFinding={setSelectedFinding}
              onStudyThreat={handleStudyThreat}
              loading={findingsLoading}
            />
          )}

          {active === 'history' && (
            <HistoryReportsView
              mode={mode}
              history={history}
              activeScan={activeScan}
              onLoadScan={handleLoadScan}
              onSelectReportScan={handleSelectReportScan}
              onDeleteScan={handleDeleteScan}
              onRefresh={refreshHistoryAndFindings}
            />
          )}

          {active === 'ai' && (
            <AiModelsView
              mode={mode}
              aiStatus={aiStatus}
              activeModel={activeModel}
              setActiveModel={setActiveModel}
              ollamaUrl={ollamaUrl}
              onRefreshAi={() => refreshHealth(ollamaUrl)}
            />
          )}

          {active === 'control' && (
            <AiControlCenterView
              roleAssignments={roleAssignments}
              onRoleAssignmentsChange={setRoleAssignments}
            />
          )}

          {active === 'settings' && (
            <SettingsView
              mode={mode}
              setMode={setMode}
              ollamaUrl={ollamaUrl}
              setOllamaUrl={setOllamaUrl}
              activeModel={activeModel}
              setActiveModel={setActiveModel}
              includeOsintDefault={includeOsint}
              setIncludeOsintDefault={setIncludeOsint}
              onSave={(url) => refreshHealth(url)}
            />
          )}

          {active === 'help' && <HelpDocsView />}
        </div>

        <footer>
          <span>
            SECURA · UNIFIED WEB CHECK · VULNAI · THREAT LAB
          </span>
          <span>Authorized defensive assessment &amp; local AI only</span>
        </footer>
      </main>

      <FindingModal
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onStatusChange={handleUpdateFindingStatus}
        onFindingUpdated={handleFindingUpdated}
        onStudyThreat={handleStudyThreat}
        canVerifyFix={activeScan?.scan_type === 'website'}
        onVerifyFix={handleVerifyWebsiteFix}
        activeModel={activeModel}
        ollamaUrl={ollamaUrl}
        roleAssignments={roleAssignments}
      />
    </div>
  );
}
