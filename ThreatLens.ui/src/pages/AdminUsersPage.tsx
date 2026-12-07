import React, { useEffect, useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../api/client';
import { compareAdminScan, extractApiErrorMessage } from '../api/comparisons';
import {
  Users,
  Trash2,
  Shield,
  User,
  ArrowUpRight,
  X,
  Mail,
  KeyRound,
  Activity,
  AlertTriangle,
  CheckCircle,
  Filter,
  RotateCcw,
  Search,
  ExternalLink,
  GitCompare,
  Loader2,
} from 'lucide-react';
import type { UserDto, AdminScanDto, AdminScanDetailDto } from '../types/threatlens';
import { useAuth } from '../context/AuthContext';
import { DateFilterDropdown, type DateRangeValue } from '../components/DateFilterDropdown';
import { ScanResultCard } from '../components/ScanResultCard';
import { ComparisonReportPanel } from '../components/ComparisonReportPanel';

export const AdminUsersPage: React.FC = () => {
  const navigate = useNavigate();
  const [users, setUsers] = useState<UserDto[]>([]);
  const [allScans, setAllScans] = useState<AdminScanDto[]>([]);
  const [selectedUser, setSelectedUser] = useState<UserDto | null>(null);
  const [selectedScanDetail, setSelectedScanDetail] = useState<AdminScanDetailDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingScans, setLoadingScans] = useState(false);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // In-memory filters for the selected user's scans
  const [scanQuery, setScanQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<'All' | 'Domain' | 'IpAddress'>('All');
  const [dateRange, setDateRange] = useState<DateRangeValue>({
    startDate: '',
    endDate: '',
    label: 'All Dates',
  });

  const { user: currentUser, token } = useAuth();

  const fetchUsersAndScans = async () => {
    try {
      setLoading(true);
      setError(null);
      const [usersRes, scansRes] = await Promise.all([
        api.get<UserDto[]>('/admin/users', {
          headers: { Authorization: `Bearer ${token}` },
        }),
        api.get<AdminScanDto[]>('/admin/scans', {
          headers: { Authorization: `Bearer ${token}` },
        }).catch(() => ({ data: [] as AdminScanDto[] })),
      ]);
      setUsers(usersRes.data);
      setAllScans(Array.isArray(scansRes.data) ? scansRes.data : []);
    } catch (err: any) {
      const errData = err.response?.data;
      setError(
        typeof errData === 'object'
          ? errData.title || JSON.stringify(errData)
          : errData || err.message
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) {
      fetchUsersAndScans();
    }
  }, [token]);

  const resetScanFilters = () => {
    setScanQuery('');
    setTypeFilter('All');
    setDateRange({ startDate: '', endDate: '', label: 'All Dates' });
  };

  const handleSelectUser = async (u: UserDto) => {
    setSelectedUser(u);
    setSelectedScanDetail(null);
    resetScanFilters();

    if (allScans.length === 0) {
      try {
        setLoadingScans(true);
        const res = await api.get<AdminScanDto[]>('/admin/scans', {
          headers: { Authorization: `Bearer ${token}` },
        });
        setAllScans(Array.isArray(res.data) ? res.data : []);
      } catch (err) {
        console.error('Failed to load user scans', err);
      } finally {
        setLoadingScans(false);
      }
    }
  };

  const userScans = useMemo(() => {
    if (!selectedUser) return [];
    return allScans.filter(
      (s) => s.userId === selectedUser.id || s.userEmail?.toLowerCase() === selectedUser.email.toLowerCase()
    );
  }, [allScans, selectedUser]);

  const filteredUserScans = useMemo(() => {
    return userScans.filter((scan) => {
      if (scanQuery.trim()) {
        const q = scanQuery.toLowerCase();
        if (!scan.target?.toLowerCase().includes(q)) return false;
      }

      if (typeFilter !== 'All' && scan.targetType !== typeFilter) {
        return false;
      }

      if (dateRange.startDate || dateRange.endDate) {
        const d = new Date(scan.createdAt);
        const scanDate = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(
          d.getDate()
        ).padStart(2, '0')}`;

        if (dateRange.startDate && scanDate < dateRange.startDate) return false;
        if (dateRange.endDate && scanDate > dateRange.endDate) return false;
      }

      return true;
    });
  }, [userScans, scanQuery, typeFilter, dateRange]);

  const hasActiveScanFilters =
    Boolean(scanQuery.trim()) ||
    typeFilter !== 'All' ||
    Boolean(dateRange.startDate || dateRange.endDate);

  const handleInspectScan = async (scanId: number) => {
    try {
      setCompareError(null);
      const res = await api.get<AdminScanDetailDto>(`/admin/scans/${scanId}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      setSelectedScanDetail(res.data);
    } catch (err) {
      console.error('Failed to load scan details', err);
    }
  };

  const handleCompareSelectedScan = async (refresh = false) => {
    if (!selectedScanDetail) return;
    try {
      setComparing(true);
      setCompareError(null);
      const updated = await compareAdminScan(selectedScanDetail.id, refresh);
      setSelectedScanDetail(updated);
    } catch (err: unknown) {
      setCompareError(extractApiErrorMessage(err, 'Failed to generate comparison report.'));
    } finally {
      setComparing(false);
    }
  };

  const handleDelete = async (e: React.MouseEvent, userId: string, email: string) => {
    e.stopPropagation();
    if (window.confirm(`Are you sure you want to delete ${email}?`)) {
      try {
        await api.delete(`/admin/users/${userId}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        setUsers((prev) => prev.filter((u) => u.id !== userId));
        if (selectedUser?.id === userId) {
          setSelectedUser(null);
          setSelectedScanDetail(null);
        }
      } catch (err: any) {
        alert(err.response?.data || 'Failed to delete user.');
      }
    }
  };

  const handleRoleChange = async (e: React.MouseEvent, userId: string, newRole: string) => {
    e.stopPropagation();
    try {
      await api.put(
        `/admin/users/${userId}/role`,
        { newRole },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      await fetchUsersAndScans();
      setSelectedUser((prev) =>
        prev && prev.id === userId ? { ...prev, roles: [newRole] } : prev
      );
    } catch (err: any) {
      alert(err.response?.data || 'Failed to update role.');
    }
  };

  const isAdmin = (roles: string[] = []) => roles.includes('Admin');

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <div className="flex items-center gap-3">
        <Users className="w-7 h-7 text-cyan-400" />
        <div>
          <h1 className="text-2xl font-bold text-white">User Management</h1>
          <p className="text-xs text-slate-400">
            Click on any user to inspect their profile, filter their scans, and manage roles
          </p>
        </div>
      </div>

      {error && (
        <div className="p-4 bg-red-950/50 border border-red-800 text-red-400 rounded-lg text-sm">
          {error}
        </div>
      )}

      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-xl">
        <table className="w-full text-left text-xs text-slate-300">
          <thead className="bg-slate-950 uppercase text-slate-500 text-[10px] tracking-wider">
            <tr>
              <th className="p-4">Investigator</th>
              <th className="p-4">Email</th>
              <th className="p-4">Role</th>
              <th className="p-4 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {loading ? (
              <tr>
                <td colSpan={4} className="p-8 text-center text-slate-500">
                  Loading users...
                </td>
              </tr>
            ) : users.length === 0 ? (
              <tr>
                <td colSpan={4} className="p-8 text-center text-slate-500">
                  No users found.
                </td>
              </tr>
            ) : (
              users.map((u) => {
                const adminRow = isAdmin(u.roles);
                const hasUserRole = u.roles?.includes('User');

                return (
                  <tr
                    key={u.id}
                    onClick={() => handleSelectUser(u)}
                    className="hover:bg-slate-800/50 transition cursor-pointer"
                  >
                    <td className="p-4 flex items-center gap-3">
                      {u.profilePictureUrl ? (
                        <img
                          src={u.profilePictureUrl}
                          alt="Avatar"
                          className="w-8 h-8 rounded-full border border-slate-700 object-cover"
                        />
                      ) : (
                        <div className="w-8 h-8 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-800 flex items-center justify-center font-bold">
                          {u.email.charAt(0).toUpperCase()}
                        </div>
                      )}
                      <span className="font-semibold text-white">{u.email.split('@')[0]}</span>
                    </td>
                    <td className="p-4">{u.email}</td>
                    <td className="p-4">
                      {adminRow ? (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-semibold bg-amber-950/30 px-2 py-1 rounded w-max">
                          <Shield className="w-3 h-3" /> Admin
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-cyan-400 font-semibold bg-cyan-950/30 px-2 py-1 rounded w-max">
                          <User className="w-3 h-3" /> User
                        </span>
                      )}
                    </td>
                    <td className="p-4 text-right space-x-2">
                      {!adminRow && !hasUserRole && (
                        <button
                          type="button"
                          onClick={(e) => handleRoleChange(e, u.id, 'User')}
                          className="px-2.5 py-1 bg-cyan-950 text-cyan-400 border border-cyan-800 rounded hover:bg-cyan-900 transition text-[10px] font-semibold cursor-pointer inline-flex items-center gap-1"
                          title="Assign User role"
                        >
                          <ArrowUpRight className="w-3 h-3" /> Make User
                        </button>
                      )}

                      {u.email !== currentUser?.email && (
                        <button
                          type="button"
                          onClick={(e) => handleDelete(e, u.id, u.email)}
                          className="p-1.5 text-slate-500 hover:text-red-400 hover:bg-red-950/30 rounded cursor-pointer transition inline-block"
                          title="Delete User"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* User Profile & Scans Modal */}
      {selectedUser && (
        <div
          onClick={() => {
            setSelectedUser(null);
            setSelectedScanDetail(null);
          }}
          className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-slate-900 border border-slate-700 rounded-2xl max-w-2xl w-full p-6 shadow-2xl space-y-5 max-h-[88vh] overflow-y-auto"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div className="flex items-center gap-3">
                {selectedUser.profilePictureUrl ? (
                  <img
                    src={selectedUser.profilePictureUrl}
                    alt="Avatar"
                    className="w-12 h-12 rounded-full border border-slate-700 object-cover"
                  />
                ) : (
                  <div className="w-12 h-12 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-800 flex items-center justify-center text-base font-bold">
                    {selectedUser.email.charAt(0).toUpperCase()}
                  </div>
                )}
                <div>
                  <h2 className="text-base font-bold text-white">
                    {selectedUser.email.split('@')[0]}
                  </h2>
                  <span className="text-xs text-cyan-400 font-medium">
                    Role: {isAdmin(selectedUser.roles) ? 'Admin' : 'User'}
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => navigate(`/admin?user=${encodeURIComponent(selectedUser.email)}`)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 text-xs font-medium transition cursor-pointer"
                  title="Open full Scans Audit filtered to this user"
                >
                  <ExternalLink className="w-3.5 h-3.5" /> Full Audit
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedUser(null);
                    setSelectedScanDetail(null);
                  }}
                  className="text-slate-400 hover:text-white p-1 rounded cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="bg-slate-950 border border-slate-800 p-3 rounded-lg flex items-center gap-2.5">
                <Mail className="w-4 h-4 text-slate-400 shrink-0" />
                <div className="min-w-0">
                  <span className="text-slate-500 block text-[11px]">Email</span>
                  <span className="text-white font-medium truncate block">
                    {selectedUser.email}
                  </span>
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800 p-3 rounded-lg flex items-center gap-2.5">
                <KeyRound className="w-4 h-4 text-slate-400 shrink-0" />
                <div className="min-w-0">
                  <span className="text-slate-500 block text-[11px]">User ID</span>
                  <span className="text-slate-300 font-mono text-[11px] break-all">
                    {selectedUser.id}
                  </span>
                </div>
              </div>
            </div>

            {/* User Scans + In-Memory Filters */}
            <div className="space-y-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-300 flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-cyan-400" /> User Scans
                </span>
                <span className="text-slate-500">
                  Showing {filteredUserScans.length} of {userScans.length}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2 bg-slate-950/70 border border-slate-800 p-2 rounded-xl">
                <div className="relative flex-1 min-w-[140px]">
                  <Search className="w-3.5 h-3.5 absolute left-2.5 top-2 text-slate-500" />
                  <input
                    type="text"
                    value={scanQuery}
                    onChange={(e) => setScanQuery(e.target.value)}
                    placeholder="Filter target..."
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div className="flex items-center gap-1 bg-slate-900 border border-slate-800 px-2 py-1 rounded-lg text-xs">
                  <Filter className="w-3 h-3 text-slate-400" />
                  <select
                    value={typeFilter}
                    onChange={(e) => setTypeFilter(e.target.value as 'All' | 'Domain' | 'IpAddress')}
                    className="bg-transparent text-slate-200 focus:outline-none cursor-pointer"
                  >
                    <option value="All" className="bg-slate-900">All Types</option>
                    <option value="Domain" className="bg-slate-900">Domain</option>
                    <option value="IpAddress" className="bg-slate-900">IP Address</option>
                  </select>
                </div>

                <DateFilterDropdown value={dateRange} onChange={setDateRange} />

                {hasActiveScanFilters && (
                  <button
                    type="button"
                    onClick={resetScanFilters}
                    className="flex items-center gap-1 text-xs text-slate-400 hover:text-cyan-400 px-1.5 py-1 transition cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" /> Reset
                  </button>
                )}
              </div>

              {loadingScans ? (
                <p className="text-xs text-slate-500 py-3 text-center">Loading user scans...</p>
              ) : filteredUserScans.length === 0 ? (
                <p className="text-xs text-slate-500 bg-slate-950 border border-slate-800 rounded-lg p-3 text-center">
                  No scans match the selected filters for this user.
                </p>
              ) : (
                <div className="bg-slate-950 border border-slate-800 rounded-lg divide-y divide-slate-800 max-h-48 overflow-y-auto">
                  {filteredUserScans.map((s) => (
                    <div
                      key={s.id}
                      onClick={() => handleInspectScan(s.id)}
                      className="px-3 py-2 flex items-center justify-between text-xs hover:bg-slate-900/80 cursor-pointer transition"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {(s.maliciousDetections ?? 0) > 0 ? (
                          <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />
                        ) : (
                          <CheckCircle className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        )}
                        <span className="text-white font-medium truncate">{s.target}</span>
                        <span className="text-[10px] text-slate-500">{s.targetType}</span>
                      </div>
                      <span className="text-[11px] text-slate-500 shrink-0">
                        {new Date(s.createdAt).toLocaleDateString('en-GB').replace(/\//g, '.')}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {selectedScanDetail && (
                <div className="pt-2 space-y-3">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Selected Scan Report</span>
                    <div className="flex items-center gap-3">
                      {!selectedScanDetail.comparisonReport && (
                        <button
                          type="button"
                          onClick={() => handleCompareSelectedScan(false)}
                          disabled={comparing}
                          className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer disabled:opacity-50"
                        >
                          {comparing ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <GitCompare className="w-3.5 h-3.5" />
                          )}
                          {comparing ? 'Comparing...' : 'Generate Comparison'}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setSelectedScanDetail(null)}
                        className="text-slate-400 hover:text-white cursor-pointer"
                      >
                        Close report
                      </button>
                    </div>
                  </div>
                  <ScanResultCard scan={selectedScanDetail} />
                  {compareError && (
                    <div className="p-3 bg-red-950/50 border border-red-800 text-red-400 rounded-lg text-xs">
                      {compareError}
                    </div>
                  )}
                  {selectedScanDetail.comparisonReport && (
                    <ComparisonReportPanel
                      report={selectedScanDetail.comparisonReport}
                      otx={selectedScanDetail.otx}
                      onRefresh={() => handleCompareSelectedScan(true)}
                      refreshing={comparing}
                    />
                  )}
                </div>
              )}
            </div>

            {selectedUser.email !== currentUser?.email && (
              <div className="flex items-center justify-between pt-2 border-t border-slate-800 gap-2">
                <div className="flex items-center gap-2">
                  {!selectedUser.roles?.includes('User') && (
                    <button
                      type="button"
                      onClick={(e) => handleRoleChange(e, selectedUser.id, 'User')}
                      className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold transition cursor-pointer"
                    >
                      Set as User
                    </button>
                  )}
                  {!selectedUser.roles?.includes('Admin') && (
                    <button
                      type="button"
                      onClick={(e) => handleRoleChange(e, selectedUser.id, 'Admin')}
                      className="px-3 py-1.5 bg-amber-600 hover:bg-amber-500 text-white rounded-lg text-xs font-semibold transition cursor-pointer"
                    >
                      Set as Admin
                    </button>
                  )}
                </div>

                <button
                  type="button"
                  onClick={(e) => handleDelete(e, selectedUser.id, selectedUser.email)}
                  className="px-3 py-1.5 bg-red-950/50 hover:bg-red-950 text-red-400 border border-red-900 rounded-lg text-xs font-semibold transition cursor-pointer"
                >
                  Delete
                </button>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};