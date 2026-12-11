import { useCallback, useEffect, useState } from 'react';
import api, { extractErrorMessage } from '../api/client';
import { useAuth } from '../context/AuthContext';
import StatCard from '../components/StatCard';
import ScanReport from '../components/ScanReport';

function badgeClass(classification) {
  if (classification === 'Dangerous') return 'badge-danger';
  if (classification === 'Suspicious') return 'badge-warning';
  return 'badge-safe';
}

export default function AdminDashboardPage() {
  const { user: currentUser } = useAuth();
  const [activeTab, setActiveTab] = useState('scans');
  const [overview, setOverview] = useState(null);
  const [users, setUsers] = useState([]);
  const [scans, setScans] = useState([]);
  const [pagination, setPagination] = useState({ page: 1, totalPages: 1, total: 0 });
  const [userSearch, setUserSearch] = useState('');
  const [scanSearch, setScanSearch] = useState('');
  const [scanClassification, setScanClassification] = useState('');
  const [scanPage, setScanPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedScan, setSelectedScan] = useState(null);

  const fetchOverview = useCallback(async () => {
    const { data } = await api.get('/admin/overview');
    setOverview(data.overview);
  }, []);

  const fetchUsers = useCallback(async () => {
    const { data } = await api.get('/admin/users', {
      params: { search: userSearch.trim() || undefined },
    });
    setUsers(data.users);
  }, [userSearch]);

  const fetchScans = useCallback(async () => {
    const { data } = await api.get('/admin/scans', {
      params: {
        page: scanPage,
        limit: 12,
        classification: scanClassification || undefined,
        search: scanSearch.trim() || undefined,
      },
    });
    setScans(data.scans);
    setPagination(data.pagination);
  }, [scanPage, scanClassification, scanSearch]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      await Promise.all([fetchOverview(), fetchUsers(), fetchScans()]);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load admin console data.'));
    } finally {
      setLoading(false);
    }
  }, [fetchOverview, fetchUsers, fetchScans]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleToggleUserStatus = async (targetUser) => {
    try {
      await api.patch(`/admin/users/${targetUser.id}/status`, {
        isActive: !targetUser.isActive,
      });
      await Promise.all([fetchUsers(), fetchOverview()]);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update user status.'));
    }
  };

  const handleToggleUserRole = async (targetUser) => {
    const nextRole = targetUser.role === 'admin' ? 'user' : 'admin';
    try {
      await api.patch(`/admin/users/${targetUser.id}/role`, { role: nextRole });
      await Promise.all([fetchUsers(), fetchOverview()]);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update user role.'));
    }
  };

  const handleDeleteScan = async (scanId) => {
    try {
      await api.delete(`/admin/scans/${scanId}`);
      if (selectedScan?._id === scanId) {
        setSelectedScan(null);
      }
      await Promise.all([fetchScans(), fetchOverview(), fetchUsers()]);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to delete scan record.'));
    }
  };

  return (
    <div className="container page-section">
      <div className="page-header">
        <div>
          <h1>Admin Security Operations Console</h1>
          <p className="muted-text">
            Monitor registered users, platform-wide URL scan logs, and top heuristic detections.
          </p>
        </div>
        <button type="button" className="btn btn-ghost" onClick={loadAll}>
          Refresh Data
        </button>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      {overview && (
        <>
          <div className="stats-grid">
            <StatCard
              label="Total Users"
              value={overview.users.total}
              subtitle={`${overview.users.active} active • ${overview.users.admins} admin(s)`}
            />
            <StatCard
              label="Total Platform Scans"
              value={overview.scans.total}
              subtitle={`${overview.scans.guestScans} guest scan(s)`}
              tone="cyan"
            />
            <StatCard
              label="Safe Classifications"
              value={overview.scans.safeCount}
              tone="safe"
            />
            <StatCard
              label="Suspicious"
              value={overview.scans.suspiciousCount}
              tone="warning"
            />
            <StatCard
              label="Dangerous"
              value={overview.scans.dangerousCount}
              subtitle={`Avg score: ${overview.scans.averageRiskScore}/100`}
              tone="danger"
            />
          </div>

          {overview.topTriggeredRules?.length > 0 && (
            <div className="card">
              <h3 className="section-heading">Top Triggered Heuristic Rules</h3>
              <div className="rules-strip">
                {overview.topTriggeredRules.map((rule) => (
                  <div key={rule.ruleId} className="rule-metric">
                    <span className="rule-name">{rule.title}</span>
                    <strong className="mono">{rule.count}x</strong>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}

      <div className="tab-bar">
        <button
          type="button"
          className={`tab-btn ${activeTab === 'scans' ? 'active' : ''}`}
          onClick={() => setActiveTab('scans')}
        >
          All Scan Records ({pagination.total})
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'users' ? 'active' : ''}`}
          onClick={() => setActiveTab('users')}
        >
          Registered Users ({users.length})
        </button>
      </div>

      {loading && !overview ? (
        <div className="card loading-panel">
          <div className="spinner" />
          <p>Loading platform telemetry...</p>
        </div>
      ) : activeTab === 'scans' ? (
        <div className="card">
          <div className="table-toolbar">
            <h2>Global Scan Audit Log</h2>
            <div className="toolbar-controls">
              <input
                type="search"
                placeholder="Search scanned URL..."
                value={scanSearch}
                onChange={(e) => {
                  setScanSearch(e.target.value);
                  setScanPage(1);
                }}
              />
              <select
                value={scanClassification}
                onChange={(e) => {
                  setScanClassification(e.target.value);
                  setScanPage(1);
                }}
                aria-label="Filter platform scans by classification"
              >
                <option value="">All Classifications</option>
                <option value="Safe">Safe</option>
                <option value="Suspicious">Suspicious</option>
                <option value="Dangerous">Dangerous</option>
              </select>
            </div>
          </div>

          {scans.length === 0 ? (
            <div className="empty-state-box">No scan records match the current filter.</div>
          ) : (
            <>
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>URL</th>
                      <th>User</th>
                      <th>Score</th>
                      <th>Classification</th>
                      <th>Date</th>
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
                          {scan.user ? (
                            <span title={scan.user.email}>{scan.user.name}</span>
                          ) : (
                            <span className="muted-text">Guest</span>
                          )}
                        </td>
                        <td>
                          <strong>{scan.riskScore}</strong>/100
                        </td>
                        <td>
                          <span className={`badge ${badgeClass(scan.classification)}`}>
                            {scan.classification}
                          </span>
                        </td>
                        <td>{new Date(scan.createdAt).toLocaleString()}</td>
                        <td className="action-cell">
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => setSelectedScan(scan)}
                          >
                            Inspect
                          </button>
                          <button
                            type="button"
                            className="btn btn-danger-ghost btn-sm"
                            onClick={() => handleDeleteScan(scan._id)}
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
                    disabled={scanPage <= 1}
                    onClick={() => setScanPage((p) => p - 1)}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    disabled={scanPage >= pagination.totalPages}
                    onClick={() => setScanPage((p) => p + 1)}
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      ) : (
        <div className="card">
          <div className="table-toolbar">
            <h2>User Accounts Monitor</h2>
            <div className="toolbar-controls">
              <input
                type="search"
                placeholder="Search name or email..."
                value={userSearch}
                onChange={(e) => setUserSearch(e.target.value)}
              />
            </div>
          </div>

          {users.length === 0 ? (
            <div className="empty-state-box">No users found.</div>
          ) : (
            <div className="table-responsive">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Scans</th>
                    <th>Dangerous</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => {
                    const isSelf = u.id === currentUser?.id;
                    return (
                      <tr key={u.id}>
                        <td>{u.name}</td>
                        <td className="mono">{u.email}</td>
                        <td>
                          <span className={`badge ${u.role === 'admin' ? 'badge-info' : 'badge-neutral'}`}>
                            {u.role.toUpperCase()}
                          </span>
                        </td>
                        <td>
                          <span className={`badge ${u.isActive ? 'badge-safe' : 'badge-danger'}`}>
                            {u.isActive ? 'Active' : 'Disabled'}
                          </span>
                        </td>
                        <td>{u.totalScans}</td>
                        <td>{u.dangerousScans}</td>
                        <td className="action-cell">
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            disabled={isSelf}
                            title={isSelf ? 'Cannot change your own role' : 'Toggle role'}
                            onClick={() => handleToggleUserRole(u)}
                          >
                            {u.role === 'admin' ? 'Make User' : 'Make Admin'}
                          </button>
                          <button
                            type="button"
                            className={`btn btn-sm ${u.isActive ? 'btn-danger-ghost' : 'btn-ghost'}`}
                            disabled={isSelf}
                            title={isSelf ? 'Cannot deactivate your own account' : 'Toggle account status'}
                            onClick={() => handleToggleUserStatus(u)}
                          >
                            {u.isActive ? 'Disable' : 'Enable'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {selectedScan && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Admin Scan Report Modal">
          <div className="modal-content">
            <div className="modal-header">
              <h2>Audit Scan Report</h2>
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
