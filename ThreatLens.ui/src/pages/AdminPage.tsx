import React, { useEffect, useState, useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import api from '../api/client';
import { compareAdminScan, extractApiErrorMessage } from '../api/comparisons';
import type { AdminScanDto, AdminScanDetailDto } from '../types/threatlens';
import { Shield, Mail, Calendar, Eye, Loader2, Filter, RotateCcw, Search, GitCompare } from 'lucide-react';
import { ScanResultCard } from '../components/ScanResultCard';
import { ComparisonReportPanel } from '../components/ComparisonReportPanel';
import { DateFilterDropdown, type DateRangeValue } from '../components/DateFilterDropdown';

export const AdminPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [adminScans, setAdminScans] = useState<AdminScanDto[]>([]);
  const [selectedScan, setSelectedScan] = useState<AdminScanDetailDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);

  // Admin filter states (in-memory)
  const [userQuery, setUserQuery] = useState(() => searchParams.get('user') || '');
  const [typeFilter, setTypeFilter] = useState<'All' | 'Domain' | 'IpAddress'>('All');
  const [dateRange, setDateRange] = useState<DateRangeValue>({
    startDate: '',
    endDate: '',
    label: 'All Dates',
  });

  useEffect(() => {
    const paramUser = searchParams.get('user');
    if (paramUser !== null) {
      setUserQuery(paramUser);
    }
  }, [searchParams]);

  useEffect(() => {
    api
      .get<AdminScanDto[]>('/admin/scans')
      .then((res) => setAdminScans(res.data))
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  }, []);

  const filteredScans = useMemo(() => {
    return adminScans.filter((scan) => {
      // 1. Filter by User Email or UserId
      if (userQuery.trim()) {
        const query = userQuery.toLowerCase();
        const matchesEmail = scan.userEmail?.toLowerCase().includes(query);
        const matchesId = scan.userId?.toLowerCase().includes(query);
        if (!matchesEmail && !matchesId) return false;
      }

      // 2. Filter by Target Type
      if (typeFilter !== 'All' && scan.targetType !== typeFilter) {
        return false;
      }

      // 3. Filter by Date or Date Range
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
  }, [adminScans, userQuery, typeFilter, dateRange]);

  const resetFilters = () => {
    setUserQuery('');
    setTypeFilter('All');
    setDateRange({ startDate: '', endDate: '', label: 'All Dates' });
  };

  const handleSelect = async (id: number) => {
    try {
      setCompareError(null);
      const res = await api.get<AdminScanDetailDto>(`/admin/scans/${id}`);
      setSelectedScan(res.data);
    } catch (err) {
      console.error(err);
    }
  };

  const handleAdminCompare = async (refresh = false) => {
    if (!selectedScan) return;
    try {
      setComparing(true);
      setCompareError(null);
      const updated = await compareAdminScan(selectedScan.id, refresh);
      setSelectedScan(updated);
    } catch (err: unknown) {
      setCompareError(extractApiErrorMessage(err, 'Failed to generate comparison report.'));
    } finally {
      setComparing(false);
    }
  };

  const hasActiveFilters =
    Boolean(userQuery.trim()) ||
    typeFilter !== 'All' ||
    Boolean(dateRange.startDate || dateRange.endDate);

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <div className="flex items-center gap-3">
        <Shield className="w-7 h-7 text-cyan-400" />
        <div>
          <h1 className="text-2xl font-bold text-white">Admin Threat Intelligence Overview</h1>
          <p className="text-xs text-slate-400">Global audit logs across all users</p>
        </div>
      </div>

      {selectedScan && (
        <div className="space-y-4">
          <div className="text-xs text-slate-400 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span>Inspecting User:</span>
              <span className="text-cyan-400 font-mono">{selectedScan.userEmail || selectedScan.userId}</span>
            </div>
            {!selectedScan.comparisonReport && (
              <button
                type="button"
                onClick={() => handleAdminCompare(false)}
                disabled={comparing}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition cursor-pointer disabled:opacity-50"
              >
                {comparing ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <GitCompare className="w-3.5 h-3.5" />
                )}
                {comparing ? 'Comparing...' : 'Generate Comparison'}
              </button>
            )}
          </div>
          <ScanResultCard scan={selectedScan} />
          {compareError && (
            <div className="p-3 bg-red-950/50 border border-red-800 text-red-400 rounded-lg text-xs">
              {compareError}
            </div>
          )}
          {selectedScan.comparisonReport && (
            <ComparisonReportPanel
              report={selectedScan.comparisonReport}
              otx={selectedScan.otx}
              onRefresh={() => handleAdminCompare(true)}
              refreshing={comparing}
            />
          )}
        </div>
      )}

      {/* Admin Filter Toolbar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 flex-1">
          {/* User Search Input */}
          <div className="relative min-w-[220px]">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
            <input
              type="text"
              placeholder="Filter by user email or ID..."
              value={userQuery}
              onChange={(e) => setUserQuery(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Type Select */}
          <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 px-2.5 py-1.5 rounded-lg text-xs">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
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

          {/* Interactive Date & Range Dropdown */}
          <DateFilterDropdown value={dateRange} onChange={setDateRange} />

          {hasActiveFilters && (
            <button
              type="button"
              onClick={resetFilters}
              className="flex items-center gap-1 text-xs text-slate-400 hover:text-cyan-400 px-2 py-1.5 transition cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" /> Reset
            </button>
          )}
        </div>

        <span className="text-xs text-slate-500">
          Showing {filteredScans.length} of {adminScans.length} scans
        </span>
      </div>

      {loading ? (
        <div className="flex flex-col items-center justify-center p-12 text-slate-400 bg-slate-900 border border-slate-800 rounded-xl space-y-3">
          <Loader2 className="w-6 h-6 animate-spin text-cyan-400" />
          <p className="text-xs">Loading audit scans...</p>
        </div>
      ) : filteredScans.length === 0 ? (
        <div className="p-8 text-center text-xs text-slate-500 bg-slate-900 border border-slate-800 rounded-xl">
          No audit scans match the selected criteria.
        </div>
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="bg-slate-950 uppercase text-slate-500 text-[10px] tracking-wider">
              <tr>
                <th className="p-3">Target</th>
                <th className="p-3">User</th>
                <th className="p-3">Type</th>
                <th className="p-3">Malicious</th>
                <th className="p-3">Date</th>
                <th className="p-3 text-right">View</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {filteredScans.map((scan) => (
                <tr key={scan.id} className="hover:bg-slate-800/40">
                  <td className="p-3 font-semibold text-white">{scan.target}</td>
                  <td className="p-3 text-slate-400 flex items-center gap-1.5">
                    <Mail className="w-3 h-3 text-slate-500" />
                    {scan.userEmail || scan.userId.substring(0, 8)}
                  </td>
                  <td className="p-3">{scan.targetType}</td>
                  <td className="p-3">
                    {(scan.maliciousDetections ?? 0) > 0 ? (
                      <span className="text-red-400 font-bold">{scan.maliciousDetections} Flags</span>
                    ) : (
                      <span className="text-emerald-400">0</span>
                    )}
                  </td>
                  <td className="p-3 text-slate-400 flex items-center gap-1">
                    <Calendar className="w-3 h-3 text-slate-500" />
                    {new Date(scan.createdAt).toLocaleDateString('en-GB').replace(/\//g, '.')}
                  </td>
                  <td className="p-3 text-right">
                    <button
                      type="button"
                      onClick={() => handleSelect(scan.id)}
                      className="p-1.5 text-cyan-400 hover:bg-cyan-950 rounded cursor-pointer"
                    >
                      <Eye className="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default AdminPage;