import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import StatCard from '../components/StatCard';
import ScanReport from '../components/ScanReport';

function badgeClass(classification) {
  if (classification === 'Dangerous') return 'badge-danger';
  if (classification === 'Suspicious') return 'badge-warning';
  return 'badge-safe';
}

export default function DashboardPage() {
  const { user } = useAuth();
  const [stats, setStats] = useState({
    totalScans: 0,
    averageRiskScore: 0,
    safeCount: 0,
    suspiciousCount: 0,
    dangerousCount: 0,
  });
  const [scans, setScans] = useState([]);
  const [pagination, setPagination] = useState({ page: 1, totalPages: 1, total: 0 });
  const [search, setSearch] = useState('');
  const [classification, setClassification] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedScan, setSelectedScan] = useState(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [statsRes, historyRes] = await Promise.all([
        api.get('/scans/stats'),
        api.get('/scans/history', {
          params: {
            page,
            limit: 8,
            classification: classification || undefined,
            search: search.trim() || undefined,
          },
        }),
      ]);
      setStats(statsRes.data.stats);
      setScans(historyRes.data.scans);
      setPagination(historyRes.data.pagination);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load dashboard data.'));
    } finally {
      setLoading(false);
    }
  }, [page, classification, search]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const handleDelete = async (scanId) => {
    try {
      await api.delete(`/scans/${scanId}`);
      if (selectedScan?._id === scanId) {
        setSelectedScan(null);
      }
      loadDashboard();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to delete scan record.'));
    }
  };

  const total = stats.totalScans || 0;
  const safePct = total ? Math.round((stats.safeCount / total) * 100) : 0;
  const suspPct = total ? Math.round((stats.suspiciousCount / total) * 100) : 0;
  const dangPct = total ? Math.max(0, 100 - safePct - suspPct) : 0;

  return (
    <div className="container page-section">
      <div className="page-header">
        <div>
          <h1>User Security Dashboard</h1>
          <p className="muted-text">
            Signed in as <strong>{user?.name}</strong> ({user?.email})
          </p>
        </div>
        <Link to="/" className="btn btn-primary">
          + New URL Scan
        </Link>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      <div className="stats-grid">
        <StatCard label="Total URLs Scanned" value={stats.totalScans} subtitle="Stored in MongoDB" />
        <StatCard label="Safe Links" value={stats.safeCount} subtitle={`${safePct}% of scans`} tone="safe" />
        <StatCard
          label="Suspicious Links"
          value={stats.suspiciousCount}
          subtitle={`${suspPct}% of scans`}
          tone="warning"
        />
        <StatCard
          label="Dangerous Links"
          value={stats.dangerousCount}
          subtitle={`${dangPct}% of scans`}
          tone="danger"
        />
        <StatCard
          label="Avg Risk Score"
          value={`${stats.averageRiskScore}`}
          subtitle="0–100 heuristic scale"
          tone="cyan"
        />
      </div>

      {total > 0 && (
        <div className="card distribution-card">
          <div className="distribution-header">
            <h3>Threat Classification Breakdown</h3>
            <span className="muted-text">{total} total recorded scans</span>
          </div>
          <div className="distribution-bar" role="img" aria-label="Scan classification breakdown">
            {stats.safeCount > 0 && (
              <div className="dist-seg dist-safe" style={{ width: `${safePct}%` }} title={`Safe: ${stats.safeCount}`} />
            )}
            {stats.suspiciousCount > 0 && (
              <div
                className="dist-seg dist-warning"
                style={{ width: `${suspPct}%` }}
                title={`Suspicious: ${stats.suspiciousCount}`}
              />
            )}
            {stats.dangerousCount > 0 && (
              <div
                className="dist-seg dist-danger"
                style={{ width: `${dangPct}%` }}
                title={`Dangerous: ${stats.dangerousCount}`}
              />
            )}
          </div>
        </div>
      )}

      <div className="card">
        <div className="table-toolbar">
          <h2>Scan History</h2>
          <div className="toolbar-controls">
            <input
              type="search"
              placeholder="Filter by URL..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
            <select
              value={classification}
              onChange={(e) => {
                setClassification(e.target.value);
                setPage(1);
              }}
              aria-label="Filter by classification"
            >
              <option value="">All Classifications</option>
              <option value="Safe">Safe</option>
              <option value="Suspicious">Suspicious</option>
              <option value="Dangerous">Dangerous</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="loading-panel">
            <div className="spinner" />
            <p>Loading scan history...</p>
          </div>
        ) : scans.length === 0 ? (
          <div className="empty-state-box">
            No matching scan records found. Try scanning a URL on the{' '}
            <Link to="/">URL Scanner</Link> page.
          </div>
        ) : (
          <>
            <div className="table-responsive">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>URL</th>
                    <th>Score</th>
                    <th>Classification</th>
                    <th>Findings</th>
                    <th>Scanned At</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((scan) => (
                    <tr key={scan._id}>
                      <td className="url-cell mono" title={scan.originalUrl}>
                        {scan.originalUrl}
                      </td>
                      <td>
                        <strong>{scan.riskScore}</strong>/100
                      </td>
                      <td>
                        <span className={`badge ${badgeClass(scan.classification)}`}>
                          {scan.classification}
                        </span>
                      </td>
                      <td>{scan.findings?.length || 0}</td>
                      <td>{new Date(scan.createdAt).toLocaleString()}</td>
                      <td className="action-cell">
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => setSelectedScan(scan)}
                        >
                          Report
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger-ghost btn-sm"
                          onClick={() => handleDelete(scan._id)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination-row">
              <span className="muted-text">
                Page {pagination.page} of {pagination.totalPages} ({pagination.total} records)
              </span>
              <div className="pagination-buttons">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => p - 1)}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={page >= pagination.totalPages}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>

      {selectedScan && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Scan Report Modal">
          <div className="modal-content">
            <div className="modal-header">
              <h2>Detailed Heuristic Scan Report</h2>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setSelectedScan(null)}
              >
                Close ✕
              </button>
            </div>
            <ScanReport scan={selectedScan} />
          </div>
        </div>
      )}
    </div>
  );
}
