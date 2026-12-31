import React from 'react';
import {
  ArrowUpRight,
  Bot,
  ChevronDown,
  CircleHelp,
  FileText,
  Globe2,
  History,
  LayoutDashboard,
  ListChecks,
  PackageSearch,
  Settings,
  Shield,
  X,
} from 'lucide-react';

const WORKSPACE_NAV = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'website', label: 'Website scanner', icon: Globe2 },
  { id: 'software', label: 'Software & Lab', icon: PackageSearch },
  { id: 'findings', label: 'Findings', icon: ListChecks, showCount: true },
  { id: 'history', label: 'Scan history', icon: History },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'ai', label: 'AI & HF Hub', icon: Bot },
];

export function Sidebar({
  active,
  setActive,
  menuOpen,
  setMenuOpen,
  findingsCount,
  aiStatus,
  activeModel,
}) {
  return (
    <aside className={`sidebar ${menuOpen ? 'open' : ''}`}>
      <div className="brand">
        <div className="brand-mark">
          <Shield size={21} />
        </div>
        <div>
          <b>
            HACKEND<span>.</span>
          </b>
          <small>UNIFIED SECURITY SUITE</small>
        </div>
        <button className="mobile-close" onClick={() => setMenuOpen(false)} aria-label="Close navigation">
          <X size={18} />
        </button>
      </div>

      <div className="workspace">
        <div className="workspace-avatar">H</div>
        <div>
          <b>Unified Workspace</b>
          <small>Web Check · VulnAI · Lab</small>
        </div>
        <ChevronDown size={15} />
      </div>

      <div className="nav-label">SECURITY WORKSPACE</div>
      <nav>
        {WORKSPACE_NAV.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              className={active === item.id ? 'active' : ''}
              onClick={() => {
                setActive(item.id);
                setMenuOpen(false);
              }}
            >
              <Icon size={17} />
              <span>{item.label}</span>
              {item.showCount && <em>{findingsCount}</em>}
            </button>
          );
        })}
      </nav>

      <div className="nav-label tools-label">CONFIGURATION</div>
      <nav>
        <button
          type="button"
          className={active === 'settings' ? 'active' : ''}
          onClick={() => {
            setActive('settings');
            setMenuOpen(false);
          }}
        >
          <Settings size={17} />
          <span>Settings</span>
        </button>
        <button
          type="button"
          className={active === 'help' ? 'active' : ''}
          onClick={() => {
            setActive('help');
            setMenuOpen(false);
          }}
        >
          <CircleHelp size={17} />
          <span>Help & docs</span>
        </button>
      </nav>

      <div className="sidebar-bottom">
        <div className="local-card">
          <div className="local-top">
            <span className={`pulse-dot ${aiStatus?.available ? '' : 'off'}`} />
            LOCAL ENGINE
          </div>
          <b>{aiStatus?.available ? 'Ollama connected' : 'AI engine offline'}</b>
          <small title={activeModel || aiStatus?.model}>
            {activeModel || aiStatus?.model || 'Start Ollama on 127.0.0.1:11434'}
          </small>
          <button
            type="button"
            onClick={() => {
              setActive('ai');
              setMenuOpen(false);
            }}
          >
            Manage models <ArrowUpRight size={13} />
          </button>
        </div>
        <div className="profile">
          <div className="profile-avatar">SA</div>
          <div>
            <b>Security Analyst</b>
            <small>Local defensive mode</small>
          </div>
        </div>
      </div>
    </aside>
  );
}
