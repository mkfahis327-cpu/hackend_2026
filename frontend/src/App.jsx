import { useEffect, useState } from 'react';
import { Bell, Menu } from 'lucide-react';
import {
  deleteScan,
  explainScan,
  fetchAiModels,
  fetchFindings,
  fetchHealth,
  fetchScanDetail,
  fetchScans,
  runWebsiteScan,
  updateFindingStatus,
} from './api';
import { AiModelsView } from './components/AiModelsView';
import { FindingModal } from './components/FindingModal';
import { FindingsView } from './components/FindingsView';
import { ReportsView, ScanHistoryView } from './components/HistoryReportsView';
import { OverviewView } from './components/OverviewView';
import { SettingsView, HelpDocsView } from './components/SettingsHelpView';
import { Sidebar } from './components/Sidebar';
import { SoftwareLabView } from './components/SoftwareLabView';
import { WebsiteScannerView } from './components/WebsiteScannerView';

const SECTION_LABELS = {
  overview: 'Overview',
  website: 'Website scanner',
  software: 'Software & Lab',
  findings: 'Findings register',
  history: 'Scan history',
  reports: 'Security reports',
  ai: 'AI & Hugging Face Hub',
  settings: 'Settings',
  help: 'Help & docs',
};

export default function App() {
  const [active, setActive] = useState('overview');
  const [menuOpen, setMenuOpen] = useState(false);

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

  const [ollamaUrl, setOllamaUrl] = useState('http://127.0.0.1:11434');
  const [aiStatus, setAiStatus] = useState({ available: false, model: 'Checking…', models: [] });
  const [activeModel, setActiveModel] = useState('');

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
              Workspace <span>/</span> <b>{SECTION_LABELS[active] || active}</b>
            </div>
          </div>

          <div className="top-actions">
            <span className="system-status">
              <i />
              {aiStatus?.available ? `Ollama · ${activeModel || aiStatus.model}` : 'Passive & Static Engine Ready'}
            </span>
            <button
              type="button"
              className="icon-btn"
              title="Refresh status"
              onClick={() => {
                refreshHealth();
                refreshHistoryAndFindings();
              }}
            >
              <Bell size={16} />
            </button>
            <div className="top-avatar">SA</div>
          </div>
        </header>

        <div className="content">
          {active === 'overview' && (
            <OverviewView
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
              onNavigate={setActive}
              onLoadScan={handleLoadScan}
            />
          )}

          {active === 'website' && (
            <WebsiteScannerView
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
              onExplainScan={handleExplainActiveScan}
              explaining={explaining}
            />
          )}

          {active === 'software' && (
            <SoftwareLabView
              activeModel={activeModel}
              ollamaUrl={ollamaUrl}
              onScanCreated={(data) => {
                setActiveScan(data);
                setFindings(data.findings || []);
                refreshHistoryAndFindings();
              }}
              onSelectFinding={setSelectedFinding}
            />
          )}

          {active === 'findings' && (
            <FindingsView
              findings={allFindings}
              onRefreshFindings={refreshHistoryAndFindings}
              onUpdateStatus={handleUpdateFindingStatus}
              onSelectFinding={setSelectedFinding}
              loading={findingsLoading}
            />
          )}

          {active === 'history' && (
            <ScanHistoryView
              history={history}
              onLoadScan={handleLoadScan}
              onDeleteScan={handleDeleteScan}
              onRefresh={refreshHistoryAndFindings}
            />
          )}

          {active === 'reports' && (
            <ReportsView
              activeScan={activeScan}
              history={history}
              onLoadScan={handleLoadScan}
            />
          )}

          {active === 'ai' && (
            <AiModelsView
              aiStatus={aiStatus}
              activeModel={activeModel}
              setActiveModel={setActiveModel}
              ollamaUrl={ollamaUrl}
              onRefreshAi={() => refreshHealth(ollamaUrl)}
            />
          )}

          {active === 'settings' && (
            <SettingsView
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
            HACKEND <b>2026</b> · UNIFIED WEB CHECK · VULNAI · LAB
          </span>
          <span>Authorized defensive assessment & local AI only</span>
        </footer>
      </main>

      <FindingModal
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onStatusChange={handleUpdateFindingStatus}
        onFindingUpdated={handleFindingUpdated}
        activeModel={activeModel}
        ollamaUrl={ollamaUrl}
      />
    </div>
  );
}
