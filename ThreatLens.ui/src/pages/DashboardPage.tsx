import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { GuestRestrictionBanner } from '../components/GuestRestrictionBanner';
import { DateFilterDropdown, type DateRangeValue } from '../components/DateFilterDropdown';
import api from '../api/client';
import { createComparedScan, extractApiErrorMessage } from '../api/comparisons';
import type { ScanResponseDto } from '../types/threatlens';
import {
  Shield,
  Play,
  Trash2,
  Clock,
  CheckCircle,
  AlertTriangle,
  Filter,
  RotateCcw,
  Search,
} from 'lucide-react';

export const DashboardPage: React.FC = () => {
  const { user, token } = useAuth();
  const navigate = useNavigate();

  const [target, setTarget] = useState('');
  const [scans, setScans] = useState<ScanResponseDto[]>([]);
  const [loadingScans, setLoadingScans] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [message, setMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // In-memory filter states
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<'All' | 'Domain' | 'IpAddress'>('All');
  const [dateRange, setDateRange] = useState<DateRangeValue>({
    startDate: '',
    endDate: '',
    label: 'All Dates',
  });

  const isGuest = user?.isGuest;

  const formatDateEn = (dateStr?: string) => {
    if (!dateStr) return '';
    return new Date(dateStr).toLocaleString('en-GB', {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).replace(/\//g, '.');
  };

  const fetchScans = useCallback(async () => {
    if (!token || isGuest) return;
    try {
      setLoadingScans(true);
      const res = await api.get<ScanResponseDto[]>('/scans', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = Array.isArray(res.data) ? res.data : [];
      setScans(data);
    } catch (err: any) {
      console.error('Failed to fetch scans:', err);
      const errData = err.response?.data;
      const errText =
        typeof errData === 'object'
          ? errData.title || errData.message || JSON.stringify(errData)
          : errData || 'Failed to load scan history.';
      setMessage({ type: 'error', text: errText });
    } finally {
      setLoadingScans(false);
    }
  }, [token, isGuest]);

  useEffect(() => {
    fetchScans();
  }, [fetchScans]);

  const filteredScans = useMemo(() => {
    return scans.filter((scan) => {
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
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
  }, [scans, searchQuery, typeFilter, dateRange]);

  const hasActiveFilters =
    Boolean(searchQuery.trim()) ||
    typeFilter !== 'All' ||
    Boolean(dateRange.startDate || dateRange.endDate);

  const resetFilters = () => {
    setSearchQuery('');
    setTypeFilter('All');
    setDateRange({ startDate: '', endDate: '', label: 'All Dates' });
  };

  const handleScanSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = target.trim();
    if (!trimmed) return;

    try {
      setSubmitting(true);
      setMessage(null);
      const created = await createComparedScan(trimmed);
      setTarget('');
      await fetchScans();
      navigate(`/scans/${created.id}`);
    } catch (err: unknown) {
      setMessage({
        type: 'error',
        text: extractApiErrorMessage(err, 'Failed to run multi-source scan and comparison.'),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteScan = async (e: React.MouseEvent, id: number) => {
    e.stopPropagation();
    try {
      await api.delete(`/scans/${id}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      setScans((prev) => prev.filter((s) => s.id !== id));
    } catch (err: any) {
      const errData = err.response?.data;
      setMessage({
        type: 'error',
        text: typeof errData === 'object' ? JSON.stringify(errData) : errData || 'Failed to delete scan.',
      });
    }
  };

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <div className="flex items-center gap-3">
        <Shield className="w-7 h-7 text-cyan-400" />
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Dashboard</h1>
          <p className="text-xs text-slate-400">Manage and execute security target analysis</p>
        </div>
      </div>

      {isGuest ? (
        <GuestRestrictionBanner />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="md:col-span-1 bg-slate-900 border border-slate-800 p-6 rounded-xl shadow-xl space-y-4 h-fit">
            <h2 className="text-lg font-semibold text-white">New Target Scan</h2>
            <form onSubmit={handleScanSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">
                  Target IP / Domain
                </label>
                <input
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder="e.g. 8.8.8.8 or example.com"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
                  required
                />
              </div>
              <button
                type="submit"
                disabled={submitting || !target.trim()}
                className="w-full flex items-center justify-center gap-2 bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold py-2 rounded-lg transition disabled:opacity-50 cursor-pointer"
              >
                <Play className="w-4 h-4" />
                {submitting ? 'Scanning & Comparing...' : 'Start Scan'}
              </button>
            </form>

            {message && (
              <div
                className={`text-xs p-3 rounded-lg border ${
                  message.type === 'success'
                    ? 'text-emerald-400 bg-emerald-950/40 border-emerald-800'
                    : 'text-red-400 bg-red-950/40 border-red-800'
                }`}
              >
                {message.text}
              </div>
            )}
          </div>

          <div className="md:col-span-2 bg-slate-900 border border-slate-800 p-6 rounded-xl shadow-xl space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold text-white">Recent Activity</h2>
              <span className="text-xs text-slate-400">
                Showing {filteredScans.length} of {scans.length} scans
              </span>
            </div>

            {/* In-Memory Filter Bar */}
            <div className="flex flex-wrap items-center gap-2 bg-slate-950/60 border border-slate-800/80 p-2.5 rounded-xl">
              <div className="relative flex-1 min-w-[160px]">
                <Search className="w-3.5 h-3.5 absolute left-2.5 top-2 text-slate-500" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search target..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 px-2.5 py-1 rounded-lg text-xs">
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

              <DateFilterDropdown value={dateRange} onChange={setDateRange} />

              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="flex items-center gap-1 text-xs text-slate-400 hover:text-cyan-400 px-2 py-1 transition cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" /> Reset
                </button>
              )}
            </div>

            {loadingScans ? (
              <p className="text-xs text-slate-400 py-6 text-center">Loading scan history...</p>
            ) : filteredScans.length === 0 ? (
              <p className="text-xs text-slate-400 py-6 text-center">
                {scans.length === 0
                  ? 'No scans yet. Start your first target scan on the left.'
                  : 'No scans match the selected filters.'}
              </p>
            ) : (
              <div className="divide-y divide-slate-800 max-h-[520px] overflow-y-auto pr-1">
                {filteredScans.map((scan) => {
                  const mal = scan.maliciousDetections ?? 0;
                  const isThreat = mal > 0;

                  return (
                    <div
                      key={scan.id}
                      onClick={() => navigate(`/scans/${scan.id}`)}
                      className="py-3 px-2.5 rounded-lg flex items-center justify-between gap-4 text-xs cursor-pointer hover:bg-slate-800/40 transition"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-2">
                          {isThreat ? (
                            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
                          ) : (
                            <CheckCircle className="w-4 h-4 text-emerald-400 shrink-0" />
                          )}
                          <span className="font-semibold text-white truncate">{scan.target}</span>
                          {scan.targetType && (
                            <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">
                              {scan.targetType}
                            </span>
                          )}
                        </div>
                        {scan.createdAt && (
                          <div className="flex items-center gap-1 text-[11px] text-slate-500">
                            <Clock className="w-3 h-3" />
                            <span>{formatDateEn(scan.createdAt)}</span>
                          </div>
                        )}
                      </div>

                      <button
                        onClick={(e) => handleDeleteScan(e, scan.id)}
                        className="p-1.5 text-slate-500 hover:text-red-400 hover:bg-red-950/30 rounded transition cursor-pointer shrink-0"
                        title="Delete scan"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};