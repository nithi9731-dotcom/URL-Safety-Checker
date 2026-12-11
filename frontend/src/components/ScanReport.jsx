import RiskGauge from './RiskGauge';

function badgeClass(classification) {
  if (classification === 'Dangerous') return 'badge-danger';
  if (classification === 'Suspicious') return 'badge-warning';
  return 'badge-safe';
}

function severityClass(severity) {
  if (severity === 'critical' || severity === 'high') return 'badge-danger';
  if (severity === 'medium') return 'badge-warning';
  return 'badge-info';
}

export default function ScanReport({ scan }) {
  if (!scan) return null;

  const {
    originalUrl,
    normalizedUrl,
    parsedUrl = {},
    riskScore,
    rawScore,
    classification,
    findings = [],
    passedChecks = [],
    summary,
    recommendations = [],
    assessmentDisclaimer = {},
    createdAt,
  } = scan;

  return (
    <section className="scan-report" aria-label="Detailed Scan Report">
      <div className="card report-provenance">
        <div className="provenance-badges">
          <span className="pill pill-cyan">Heuristic Rule-Based Assessment</span>
          <span className="pill pill-neutral">
            Threat Intel Feed: {assessmentDisclaimer.threatIntelStatus || 'Not Checked (Local Heuristic Mode)'}
          </span>
          <span className="pill pill-safe">Remote Fetch: Disabled (URL Never Visited)</span>
        </div>
        <p className="provenance-note">
          {assessmentDisclaimer.notice ||
            'This assessment is based strictly on static heuristic rules. No live HTTP request was sent to the target URL, and no external threat-intelligence database was queried.'}
        </p>
      </div>

      <div className="card report-hero">
        <RiskGauge score={riskScore} classification={classification} />

        <div className="report-hero-details">
          <div className="report-title-row">
            <span className={`classification-badge ${badgeClass(classification)}`}>
              {classification}
            </span>
            {createdAt && (
              <span className="muted-text">
                Scanned {new Date(createdAt).toLocaleString()}
              </span>
            )}
          </div>

          <h2 className="report-url mono" title={normalizedUrl || originalUrl}>
            {originalUrl}
          </h2>

          <p className="report-summary">{summary}</p>

          <div className="score-meta-row">
            <span>
              Risk Score: <strong>{riskScore}/100</strong>
              {typeof rawScore === 'number' && rawScore > 100 && (
                <small className="muted-text"> (uncapped raw points: {rawScore})</small>
              )}
            </span>
            <span>
              Triggered Rules: <strong>{findings.length}</strong>
            </span>
            <span>
              Passed Checks: <strong>{passedChecks.length}</strong>
            </span>
          </div>
        </div>
      </div>

      <div className="card">
        <h3 className="section-heading">URL Structural Anatomy</h3>
        <div className="anatomy-grid">
          <div className="anatomy-item">
            <span className="anatomy-label">Protocol</span>
            <span className="anatomy-value mono">
              {parsedUrl.protocol?.toUpperCase() || '—'}{' '}
              {parsedUrl.protocol === 'https' ? '🔒' : '⚠'}
            </span>
          </div>
          <div className="anatomy-item">
            <span className="anatomy-label">Hostname</span>
            <span className="anatomy-value mono">{parsedUrl.hostname || '—'}</span>
          </div>
          <div className="anatomy-item">
            <span className="anatomy-label">Registrable Domain</span>
            <span className="anatomy-value mono">{parsedUrl.registrableDomain || '—'}</span>
          </div>
          <div className="anatomy-item">
            <span className="anatomy-label">Subdomains ({parsedUrl.subdomainCount ?? 0})</span>
            <span className="anatomy-value mono">
              {parsedUrl.subdomains?.length ? parsedUrl.subdomains.join('.') : 'None'}
            </span>
          </div>
          <div className="anatomy-item">
            <span className="anatomy-label">Top-Level Domain</span>
            <span className="anatomy-value mono">
              {parsedUrl.tld ? `.${parsedUrl.tld}` : parsedUrl.isIpAddress ? 'IP Host' : '—'}
            </span>
          </div>
          <div className="anatomy-item">
            <span className="anatomy-label">URL Length</span>
            <span className="anatomy-value mono">{parsedUrl.urlLength ?? originalUrl.length} chars</span>
          </div>
          <div className="anatomy-item">
            <span className="anatomy-label">Path</span>
            <span className="anatomy-value mono">{parsedUrl.path || '/'}</span>
          </div>
          <div className="anatomy-item">
            <span className="anatomy-label">Port / Host Type</span>
            <span className="anatomy-value mono">
              {parsedUrl.port ? `:${parsedUrl.port}` : 'Default'} •{' '}
              {parsedUrl.isIpAddress ? 'IP Address' : 'Domain'}
            </span>
          </div>
        </div>
      </div>

      <div className="report-columns">
        <div className="card">
          <h3 className="section-heading">
            Detected Risk Indicators ({findings.length})
          </h3>
          {findings.length === 0 ? (
            <div className="empty-state-box">
              No suspicious or malicious heuristic patterns were triggered for this URL.
            </div>
          ) : (
            <div className="findings-list">
              {findings.map((finding, idx) => (
                <article key={`${finding.ruleId}-${idx}`} className="finding-card">
                  <div className="finding-header">
                    <div>
                      <span className="finding-category">{finding.category}</span>
                      <h4>{finding.title}</h4>
                    </div>
                    <div className="finding-badges">
                      <span className={`badge ${severityClass(finding.severity)}`}>
                        {finding.severity.toUpperCase()}
                      </span>
                      <span className="points-chip">+{finding.points} pts</span>
                    </div>
                  </div>
                  <p className="finding-desc">{finding.description}</p>
                  {finding.evidence && (
                    <div className="evidence-line">
                      <span>Evidence:</span>
                      <code className="mono">{finding.evidence}</code>
                    </div>
                  )}
                </article>
              ))}
            </div>
          )}
        </div>

        <div className="report-side-stack">
          <div className="card">
            <h3 className="section-heading">Passed Security Checks ({passedChecks.length})</h3>
            {passedChecks.length === 0 ? (
              <p className="muted-text">No baseline checks passed cleanly.</p>
            ) : (
              <ul className="passed-list">
                {passedChecks.map((check) => (
                  <li key={check.ruleId} className="passed-item">
                    <span className="check-icon" aria-hidden="true">✓</span>
                    <div>
                      <strong>{check.title}</strong>
                      <p>{check.description}</p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="card">
            <h3 className="section-heading">Recommended Actions</h3>
            <ul className="recommendations-list">
              {recommendations.map((rec, idx) => (
                <li key={idx}>{rec}</li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
