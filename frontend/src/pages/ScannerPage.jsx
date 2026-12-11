import { useState } from 'react';
import { Link } from 'react-router-dom';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import ScanReport from '../components/ScanReport';

const SAMPLE_URLS = [
  {
    label: 'Safe HTTPS',
    url: 'https://developer.mozilla.org/en-US/docs/Web/Security',
  },
  {
    label: 'URL Shortener',
    url: 'https://bit.ly/3xDemoShortUrl',
  },
  {
    label: 'IP Address Login',
    url: 'http://192.168.10.25/banking/login/verify',
  },
  {
    label: 'Phishing Lookalike',
    url: 'http://login.secure.paypal.com.verify-account.xyz/signin?update=password',
  },
];

export default function ScannerPage() {
  const { user } = useAuth();
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [savedToHistory, setSavedToHistory] = useState(false);

  const runAnalysis = async (targetUrl) => {
    const trimmed = targetUrl.trim();
    if (!trimmed) {
      setError('Please enter a website URL (e.g., https://example.com).');
      return;
    }

    setError('');
    setLoading(true);
    try {
      const { data } = await api.post('/scans/analyze', { url: trimmed });
      setScanResult(data.scan);
      setSavedToHistory(Boolean(data.savedToUserHistory));
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to analyze URL.'));
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    runAnalysis(urlInput);
  };

  const handleSampleClick = (sampleUrl) => {
    setUrlInput(sampleUrl);
    runAnalysis(sampleUrl);
  };

  return (
    <div className="container page-section">
      <section className="hero-panel card">
        <div className="hero-eyebrow">
          <span className="pulse-dot" />
          STATIC HEURISTIC URL ANALYSIS • ZERO REMOTE FETCHING
        </div>
        <h1>Inspect Suspicious Links Before You Click</h1>
        <p className="hero-subtitle">
          Analyze any <code>http://</code> or <code>https://</code> URL for phishing indicators,
          brand impersonation, IP-based hosts, URL shorteners, punycode lookalikes, and structural
          obfuscation—without ever visiting or executing the target page.
        </p>

        <form className="scanner-form" onSubmit={handleSubmit} noValidate>
          <div className="scanner-input-wrap">
            <input
              type="url"
              className="scanner-input mono"
              placeholder="https://example.com/login"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              aria-label="Website URL to analyze"
              disabled={loading}
            />
            <button type="submit" className="btn btn-primary btn-lg" disabled={loading}>
              {loading ? 'Analyzing...' : 'Scan URL'}
            </button>
          </div>
        </form>

        <div className="sample-row">
          <span className="sample-label">Try sample test cases:</span>
          <div className="sample-chips">
            {SAMPLE_URLS.map((sample) => (
              <button
                key={sample.label}
                type="button"
                className="chip-btn"
                onClick={() => handleSampleClick(sample.url)}
                disabled={loading}
              >
                {sample.label}
              </button>
            ))}
          </div>
        </div>

        {error && (
          <div className="alert alert-danger" role="alert">
            {error}
          </div>
        )}
      </section>

      {scanResult && (
        <>
          <div className="history-banner">
            {savedToHistory ? (
              <span>
                ✓ Saved to your scan history.{' '}
                <Link to="/dashboard">View Dashboard &amp; Statistics →</Link>
              </span>
            ) : (
              <span>
                Guest scan completed.{' '}
                <Link to="/login">Log in</Link> or <Link to="/register">Register</Link> to save
                scans to your personal history and view analytics.
              </span>
            )}
          </div>
          <ScanReport scan={scanResult} />
        </>
      )}

      {!scanResult && (
        <section className="features-grid" aria-label="Detection Capabilities">
          <div className="card feature-tile">
            <h3>Protocol &amp; Port Inspection</h3>
            <p>Flags unencrypted HTTP traffic and non-standard service ports used by phishing kits.</p>
          </div>
          <div className="card feature-tile">
            <h3>Domain &amp; Subdomain Forensics</h3>
            <p>Detects raw IP hosts, deep subdomain layering, punycode homographs, and high-risk TLDs.</p>
          </div>
          <div className="card feature-tile">
            <h3>Rule-Based Phishing Engine</h3>
            <p>Correlates brand impersonation, credential lures, URL shorteners, and obfuscation into a 0–100 score.</p>
          </div>
          <div className="card feature-tile">
            <h3>Safe Static Execution</h3>
            <p>Never resolves, fetches, or renders untrusted URLs—completely eliminating drive-by exposure.</p>
          </div>
        </section>
      )}
    </div>
  );
}
