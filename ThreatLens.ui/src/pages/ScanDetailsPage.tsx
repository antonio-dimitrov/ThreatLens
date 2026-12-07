import React, { useEffect, useState } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import api from '../api/client';
import { compareExistingScan, extractApiErrorMessage } from '../api/comparisons';
import { useAuth } from '../context/AuthContext';
import { ScanResultCard } from '../components/ScanResultCard';
import { ComparisonReportPanel } from '../components/ComparisonReportPanel';
import type { ScanDetailDto } from '../types/threatlens';
import { ArrowLeft, GitCompare, Loader2, Trash2 } from 'lucide-react';

export const ScanDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { token } = useAuth();

  const [scan, setScan] = useState<ScanDetailDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const loadScan = async () => {
      if (!id || !token) return;
      try {
        setLoading(true);
        setError(null);
        const res = await api.get<ScanDetailDto>(`/scans/${id}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        setScan(res.data);
      } catch (err: any) {
        const errData = err.response?.data;
        setError(
          typeof errData === 'object'
            ? errData.title || errData.message || JSON.stringify(errData)
            : errData || 'Failed to load scan details.'
        );
      } finally {
        setLoading(false);
      }
    };

    loadScan();
  }, [id, token]);

  const handleDelete = async () => {
    if (!id || !token) return;
    try {
      await api.delete(`/scans/${id}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      navigate('/dashboard');
    } catch (err: any) {
      alert(err.response?.data || 'Failed to delete scan.');
    }
  };

  const handleRunComparison = async (refresh = false) => {
    if (!scan) return;
    try {
      setComparing(true);
      setCompareError(null);
      const updated = await compareExistingScan(scan.id, refresh);
      setScan(updated);
    } catch (err: unknown) {
      setCompareError(
        extractApiErrorMessage(err, 'Failed to generate multi-source comparison report.')
      );
    } finally {
      setComparing(false);
    }
  };

  if (loading) {
    return (
      <div className="max-w-5xl mx-auto px-4 py-10 text-xs text-slate-400">
        Loading scan report...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="max-w-5xl mx-auto px-4 py-10 space-y-4">
        <div className="p-4 bg-red-950/50 border border-red-800 text-red-400 rounded-lg text-sm">
          {error || 'Scan not found.'}
        </div>
        <Link
          to="/dashboard"
          className="inline-flex items-center gap-2 text-xs text-cyan-400 hover:underline"
        >
          <ArrowLeft className="w-4 h-4" /> Back to Dashboard
        </Link>
      </div>
    );
  }

  return (
    <div className="max-w-5xl mx-auto px-4 py-8 space-y-6">
      <div className="flex items-center justify-between gap-4">
        <Link
          to="/dashboard"
          className="inline-flex items-center gap-2 text-xs text-slate-400 hover:text-white transition"
        >
          <ArrowLeft className="w-4 h-4" /> Back to Dashboard
        </Link>

        <button
          onClick={handleDelete}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs text-red-400 bg-red-950/30 border border-red-900/60 hover:bg-red-950/60 rounded-lg transition cursor-pointer"
        >
          <Trash2 className="w-3.5 h-3.5" /> Delete Scan
        </button>
      </div>

      {/* Използваме директно твоя готов компонент */}
      <ScanResultCard scan={scan} />

      {compareError && (
        <div className="p-4 bg-red-950/50 border border-red-800 text-red-400 rounded-xl text-xs flex items-center justify-between gap-4">
          <span>{compareError}</span>
          <button
            type="button"
            onClick={() => handleRunComparison(Boolean(scan.comparisonReport))}
            className="px-3 py-1 rounded bg-red-900/60 hover:bg-red-900 text-red-200 font-semibold cursor-pointer shrink-0"
          >
            Retry
          </button>
        </div>
      )}

      {scan.comparisonReport ? (
        <ComparisonReportPanel
          report={scan.comparisonReport}
          otx={scan.otx}
          onRefresh={() => handleRunComparison(true)}
          refreshing={comparing}
        />
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-cyan-950 text-cyan-400 border border-cyan-800">
              <GitCompare className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white">
                Multi-Source Comparison (AlienVault OTX + Cloudflare AI)
              </h3>
              <p className="text-xs text-slate-400">
                Cross-check this saved VirusTotal scan against AlienVault OTX threat pulses and save the comparison report to history.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => handleRunComparison(false)}
            disabled={comparing}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition cursor-pointer disabled:opacity-50"
          >
            {comparing ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" /> Running Comparison...
              </>
            ) : (
              <>
                <GitCompare className="w-4 h-4" /> Compare with AlienVault OTX &amp; AI
              </>
            )}
          </button>
        </div>
      )}
    </div>
  );
};