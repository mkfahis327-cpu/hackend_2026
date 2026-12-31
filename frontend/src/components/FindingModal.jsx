import React, { useEffect, useState } from 'react';
import { BookOpen, RefreshCw, ShieldAlert, Sparkles, X } from 'lucide-react';
import { analyzeSingleFinding } from '../api';
import { SeverityBadge } from './SeverityBadge';

const STATUS_OPTIONS = ['Open', 'Reviewing', 'Resolved', 'False Positive'];

export function FindingModal({
  finding,
  onClose,
  onStatusChange,
  onFindingUpdated,
  onStudyThreat,
  canVerifyFix,
  onVerifyFix,
  activeModel,
  ollamaUrl,
  roleAssignments = {},
}) {
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState('');
  const [hypothesis, setHypothesis] = useState(finding?.ai_hypothesis || null);
  const [secondOpinion, setSecondOpinion] = useState(null);

  useEffect(() => {
    setHypothesis(finding?.ai_hypothesis || null);
    setSecondOpinion(null);
    setErr('');
    setBusy('');
  }, [finding?.id]);

  if (!finding) return null;
  const isPotential = finding.assessment_status === 'potential_vulnerability';
  const isStaticCodeFinding = isPotential && String(finding.source || '').toLowerCase().includes('static');

  async function runAi(role) {
    setErr('');
    setBusy(role);
    try {
      const assignment = roleAssignments[role];
      const res = await analyzeSingleFinding({
        scanId: finding.scan_id,
        findingId: finding.id > 0 ? finding.id : undefined,
        finding,
        model: assignment?.model_id || activeModel || undefined,
        baseUrl: assignment?.base_url || ollamaUrl || undefined,
        providerType: assignment?.provider_type || 'ollama',
        role,
      });
      if (role === 'second_opinion') {
        setSecondOpinion(res);
      } else {
        setHypothesis(res);
        onFindingUpdated?.(finding.id, { ai_hypothesis: res });
      }
    } catch (e) {
      setErr(e.message || 'Ollama analysis failed');
    } finally {
      setBusy('');
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <div className="panel-head" style={{ borderBottom: '1px solid #1c2a3f', paddingBottom: 12 }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
              <SeverityBadge value={finding.severity} />
              <span className="pill">{finding.rule_id || 'OBSERVATION'}</span>
              <span className="pill">{finding.source || 'Scanner'}</span>
            </div>
            <h3 style={{ fontSize: 17 }}>{finding.title}</h3>
            <p className="mono" style={{ fontSize: 11, color: '#8496ae', marginTop: 4 }}>
              {finding.category} · {finding.asset}
              {finding.line_number ? `:${finding.line_number}` : ''}
            </p>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close finding detail">
            <X size={16} />
          </button>
        </div>

        <div style={{ display: 'grid', gap: 14 }}>
          <div>
            <div className="nav-label" style={{ paddingLeft: 0 }}>
              {isPotential ? 'POTENTIAL VULNERABILITY · STATIC MATCH' : 'CONFIRMED OBSERVATION · EXPLOITABILITY NOT ESTABLISHED'}
            </div>
            <p style={{ margin: 0, fontSize: 13, lineHeight: 1.55, color: '#dbe7f6' }}>{finding.detail}</p>
            <p style={{ margin: '7px 0 0', fontSize: 11, lineHeight: 1.5, color: '#9ab0c7' }}>
              {isPotential
                ? 'A scanner pattern matched this code. Review the surrounding logic and runtime context before treating it as a vulnerability.'
                : 'The scanner directly observed this configuration or response behavior. This confirms the observation, not that it is exploitable.'}
            </p>
          </div>

          {finding.evidence && (
            <div>
              <div className="nav-label" style={{ paddingLeft: 0 }}>CAPTURED EVIDENCE</div>
              <pre className="code-box" style={{ margin: 0 }}>{finding.evidence}</pre>
            </div>
          )}

          <div>
            <div className="nav-label" style={{ paddingLeft: 0 }}>RECOMMENDED REMEDIATION</div>
            <p style={{ margin: 0, fontSize: 13, lineHeight: 1.55, color: '#9ee6cf' }}>{finding.fix}</p>
          </div>

          {(finding.configuration_example || finding.documentation_url) && (
            <div className="panel" style={{ background: '#09121e', marginTop: 0 }}>
              <div className="nav-label" style={{ paddingLeft: 0 }}>GUIDED REMEDIATION</div>
              {finding.configuration_example && (
                <pre className="code-box" style={{ margin: '6px 0 10px' }}>{finding.configuration_example}</pre>
              )}
              {finding.documentation_url && (
                <a href={finding.documentation_url} target="_blank" rel="noreferrer" className="btn btn-ghost btn-sm">
                  <BookOpen size={13} /> Relevant documentation
                </a>
              )}
              <p style={{ fontSize: 11, color: '#8496ae', margin: '9px 0 0' }}>
                Adapt examples to your framework and verify behavior in a test environment before deployment.
              </p>
            </div>
          )}

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
              flexWrap: 'wrap',
              borderTop: '1px solid #1c2a3f',
              paddingTop: 12,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 11, color: '#8496ae' }}>Status:</span>
              <select
                className="select"
                style={{ width: 'auto' }}
                value={finding.status || 'Open'}
                onChange={(e) => onStatusChange?.(finding.id, e.target.value)}
                disabled={!finding.id || finding.id <= 0}
              >
                {STATUS_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>{opt}</option>
                ))}
              </select>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {onStudyThreat && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => {
                    onClose();
                    onStudyThreat(finding.rule_id);
                  }}
                >
                  <BookOpen size={13} /> Study Threat &amp; Proof
                </button>
              )}
              {canVerifyFix && onVerifyFix && (
                <button type="button" className="btn btn-outline btn-sm" onClick={onVerifyFix}>
                  <RefreshCw size={13} /> Verify fix with a new scan
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!!busy}
                onClick={() => runAi('security_analyst')}
              >
                {busy === 'security_analyst' ? <RefreshCw size={13} className="spin" /> : <Sparkles size={13} />}
                {roleAssignments.security_analyst ? 'Explain with assigned model' : 'Explain with Ollama'}
              </button>
              {isStaticCodeFinding && (
                <button
                  type="button"
                  className="btn btn-outline btn-sm"
                  disabled={!!busy}
                  onClick={() => runAi('code_reviewer')}
                >
                  {busy === 'code_reviewer' ? <RefreshCw size={13} className="spin" /> : <ShieldAlert size={13} />}
                  Review code
                </button>
              )}
              <button
                type="button"
                className="btn btn-outline btn-sm"
                disabled={!!busy}
                onClick={() => runAi('second_opinion')}
              >
                {busy === 'second_opinion' ? <RefreshCw size={13} className="spin" /> : <ShieldAlert size={13} />}
                Second Opinion
              </button>
            </div>
          </div>

          {err && <div className="notice">{err}</div>}

          {hypothesis && (
            <div className="panel" style={{ background: '#09121e', borderColor: '#21455d' }}>
              <div className="panel-head">
                <div>
                  <h3 style={{ color: '#7eeaff' }}>AI Security Translator</h3>
                  <p>
                    Model: {hypothesis.analyzed_by_model} · Confidence: {hypothesis.confidence} ·{' '}
                    JSON Validated: {hypothesis.validated_json ? 'Yes' : 'Fallback'}
                  </p>
                </div>
              </div>
              <div style={{ fontSize: 12.5, lineHeight: 1.55, marginTop: 0 }}>
                <b>What was detected?</b>
                <p style={{ margin: '4px 0 10px' }}>{hypothesis.what_detected || hypothesis.summary}</p>
                <b>Why does it matter?</b>
                <p style={{ margin: '4px 0 10px' }}>{hypothesis.why_it_matters || hypothesis.risk_hypothesis}</p>
                <b>How serious is it?</b>
                <p style={{ margin: '4px 0 10px' }}><SeverityBadge value={hypothesis.severity || finding.severity} /></p>
                <b>How can it be fixed?</b>
              </div>
              {Array.isArray(hypothesis.remediation_steps) && (
                <ul style={{ margin: '6px 0 0', paddingLeft: 18, fontSize: 12, color: '#b7cae0' }}>
                  {hypothesis.remediation_steps.map((step, i) => (
                    <li key={i} style={{ marginBottom: 3 }}>{step}</li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {secondOpinion && (
            <div className="panel" style={{ background: '#111824', borderColor: '#4c3e21' }}>
              <div className="panel-head">
                <div>
                  <h3 style={{ color: '#fbbf24' }}>Second Opinion Review</h3>
                  <p>Model: {secondOpinion.analyzed_by_model} · Confidence: {secondOpinion.confidence}</p>
                </div>
              </div>
              <p style={{ fontSize: 12.5, lineHeight: 1.55, margin: 0 }}>{secondOpinion.summary}</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
