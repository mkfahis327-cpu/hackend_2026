import React from 'react';

export function SeverityBadge({ value }) {
  const label = value || 'Info';
  return (
    <span className={`severity ${label.toLowerCase()}`}>
      <i />
      {label}
    </span>
  );
}

export function RiskDonut({ summary }) {
  const total = summary?.total || 0;
  const segments = [
    { label: 'Critical', count: summary?.critical || 0, color: '#ef4444' },
    { label: 'High', count: summary?.high || 0, color: '#f87185' },
    { label: 'Medium', count: summary?.medium || 0, color: '#fbbf24' },
    { label: 'Low', count: summary?.low || 0, color: '#34d399' },
    { label: 'Info', count: summary?.info || 0, color: '#60a5fa' },
  ];
  const radius = 40;
  const circ = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 18, flexWrap: 'wrap' }}>
      <svg width="108" height="108" viewBox="0 0 108 108" aria-label="Severity distribution chart">
        <circle cx="54" cy="54" r={radius} fill="none" stroke="#1b293d" strokeWidth="12" />
        {total > 0 &&
          segments.map((seg) => {
            if (!seg.count) return null;
            const dash = (seg.count / total) * circ;
            const el = (
              <circle
                key={seg.label}
                cx="54"
                cy="54"
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth="12"
                strokeDasharray={`${dash} ${circ - dash}`}
                strokeDashoffset={-offset}
                transform="rotate(-90 54 54)"
              />
            );
            offset += dash;
            return el;
          })}
        <text x="54" y="51" textAnchor="middle" fill="#f1f5fc" fontSize="20" fontWeight="700">
          {total}
        </text>
        <text x="54" y="67" textAnchor="middle" fill="#8291a7" fontSize="9">
          FINDINGS
        </text>
      </svg>
      <div className="risk-bars" style={{ flex: 1, minWidth: 160 }}>
        {segments.map((s) => (
          <div className="risk-line" key={s.label}>
            <span>{s.label}</span>
            <div>
              <i
                className={s.label.toLowerCase()}
                style={{ width: `${Math.max(s.count ? 8 : 0, (s.count / (total || 1)) * 100)}%` }}
              />
            </div>
            <b>{s.count}</b>
          </div>
        ))}
      </div>
    </div>
  );
}
