import React from 'react';
import {
  AlertTriangle,
  CheckCircle,
  Cpu,
  GitCompare,
  Loader2,
  Radar,
  RefreshCw,
  ServerOff,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Sparkles,
} from 'lucide-react';
import type {
  ComparisonReportDto,
  ComparisonVerdict,
  DiscrepancySeverity,
  OtxScanDto,
  ReportGenerationMode,
  SourceStatus,
  SourceVerdict,
} from '../types/comparison';

interface ComparisonReportPanelProps {
  report: ComparisonReportDto;
  otx?: OtxScanDto | null;
  onRefresh?: () => void;
  refreshing?: boolean;
}

const VERDICT_STYLES: Record<ComparisonVerdict, string> = {
  malicious: 'bg-red-950 text-red-400 border-red-800',
  suspicious: 'bg-amber-950 text-amber-400 border-amber-800',
  clean: 'bg-emerald-950 text-emerald-400 border-emerald-800',
  inconclusive: 'bg-slate-800 text-slate-300 border-slate-700',
};

const SOURCE_VERDICT_STYLES: Record<SourceVerdict, string> = {
  malicious: 'bg-red-950/70 text-red-400 border-red-900',
  suspicious: 'bg-amber-950/70 text-amber-400 border-amber-900',
  clean: 'bg-emerald-950/70 text-emerald-400 border-emerald-900',
  unknown: 'bg-slate-800 text-slate-400 border-slate-700',
};

const STATUS_LABELS: Record<SourceStatus, { label: string; dot: string }> = {
  ok: { label: 'OK', dot: 'bg-emerald-400' },
  not_found: { label: 'No Record', dot: 'bg-slate-400' },
  rate_limited: { label: 'Rate Limited', dot: 'bg-amber-400' },
  timeout: { label: 'Timed Out', dot: 'bg-amber-400' },
  error: { label: 'Unavailable', dot: 'bg-red-400' },
};

const SEVERITY_BORDER: Record<DiscrepancySeverity, string> = {
  high: 'border-l-red-500',
  medium: 'border-l-amber-500',
  low: 'border-l-slate-500',
};

const SEVERITY_BADGE: Record<DiscrepancySeverity, string> = {
  high: 'bg-red-950 text-red-400 border-red-800',
  medium: 'bg-amber-950 text-amber-400 border-amber-800',
  low: 'bg-slate-800 text-slate-300 border-slate-700',
};

const formatDateTime = (iso: string): string => {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed
    .toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })
    .replace(/\//g, '.');
};

const formatCategory = (raw: string): string =>
  raw.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());

const normalizeMode = (mode?: string): ReportGenerationMode => {
  switch (mode?.toLowerCase()) {
    case 'local-fallback':
      return 'local-fallback';
    case 'agent-fallback':
    case 'fallback':
      return 'agent-fallback';
    default:
      return 'cloudflare-agent';
  }
};

const isSourceUnavailable = (status: SourceStatus, treatNotFoundAsUnavailable = false): boolean =>
  status === 'timeout' ||
  status === 'rate_limited' ||
  status === 'error' ||
  (treatNotFoundAsUnavailable && status === 'not_found');

export const ComparisonReportPanel: React.FC<ComparisonReportPanelProps> = ({
  report,
  otx,
  onRefresh,
  refreshing = false,
}) => {
  const verdictBadgeClass = VERDICT_STYLES[report.verdict] ?? VERDICT_STYLES.inconclusive;
  const clampedConfidence = Math.max(0, Math.min(100, Math.round(report.confidenceScore)));
  const confidenceBarColor =
    clampedConfidence >= 75
      ? 'bg-cyan-400'
      : clampedConfidence >= 50
      ? 'bg-amber-400'
      : 'bg-slate-400';

  const source1Status = STATUS_LABELS[report.source1Summary.status] ?? STATUS_LABELS.error;
  const source2Status = STATUS_LABELS[report.source2Summary.status] ?? STATUS_LABELS.error;

  const generationMode = normalizeMode(report.generationMode);
  const source1Degraded = isSourceUnavailable(report.source1Summary.status, true);
  const source2Degraded = isSourceUnavailable(report.source2Summary.status, false);
  const hasPartialSources = source1Degraded || source2Degraded || report.isPartial;

  const partialSourceMessage = (() => {
    if (source1Degraded && !source2Degraded) {
      return `${report.source1Summary.provider} was unavailable (${source1Status.label.toLowerCase()}); this report is based on ${report.source2Summary.provider}.`;
    }
    if (source2Degraded && !source1Degraded) {
      return `${report.source2Summary.provider} was unavailable (${source2Status.label.toLowerCase()}); this report is based on ${report.source1Summary.provider}.`;
    }
    if (source1Degraded && source2Degraded) {
      return 'Both external threat-intelligence providers were unavailable for this report.';
    }
    return 'Some external threat-intelligence signals were incomplete; confidence is capped accordingly.';
  })();

  const modeBadge =
    generationMode === 'local-fallback'
      ? {
          label: 'Local Fallback',
          classes: 'bg-amber-950/60 border-amber-800/80 text-amber-300',
          icon: <ServerOff className="w-3 h-3" />,
        }
      : generationMode === 'agent-fallback'
      ? {
          label: 'Agent Fallback',
          classes: 'bg-amber-950/60 border-amber-800/80 text-amber-300',
          icon: <Cpu className="w-3 h-3" />,
        }
      : {
          label: 'AI Agent Report',
          classes: 'bg-cyan-950/70 border-cyan-800/80 text-cyan-300',
          icon: <Sparkles className="w-3 h-3" />,
        };

  return (
    <div className="space-y-5">
      {/* Non-blocking status banners (partial sources and/or fallback mode) */}
      {(hasPartialSources || generationMode !== 'cloudflare-agent') && (
        <div className="space-y-2">
          {generationMode !== 'cloudflare-agent' && (
            <div className="flex items-start gap-3 p-3.5 rounded-xl bg-amber-950/30 border border-amber-800/60 text-amber-200 text-xs">
              {generationMode === 'local-fallback' ? (
                <ServerOff className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              ) : (
                <Cpu className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              )}
              <div className="space-y-0.5">
                <span className="font-semibold text-amber-100">
                  {generationMode === 'local-fallback'
                    ? 'Local Fallback Report:'
                    : 'Agent Deterministic Fallback:'}
                </span>{' '}
                {generationMode === 'local-fallback'
                  ? 'The Cloudflare Agent was unavailable, so this comparison was generated locally using deterministic analysis and saved.'
                  : 'Workers AI synthesis was unavailable, so the Cloudflare Agent generated this comparison using deterministic analysis.'}
                {report.fallbackReason && (
                  <p className="text-[11px] text-amber-300/80">
                    Details: {report.fallbackReason}
                  </p>
                )}
              </div>
            </div>
          )}

          {hasPartialSources && (
            <div className="flex items-start gap-3 p-3.5 rounded-xl bg-slate-900 border border-amber-800/50 text-amber-200 text-xs">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-amber-100">Partial Source Data:</span>{' '}
                {partialSourceMessage} Confidence is capped accordingly.
              </div>
            </div>
          )}
        </div>
      )}

      {/* Header + Verdict + Executive Summary */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-2xl space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-cyan-950 text-cyan-400 border border-cyan-800">
              <GitCompare className="w-5 h-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-lg font-bold text-white">
                  Multi-Source Comparison Report
                </h2>
                <span
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-semibold ${modeBadge.classes}`}
                >
                  {modeBadge.icon} {modeBadge.label}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                VirusTotal vs. AlienVault OTX • Generated {formatDateTime(report.generatedAt)}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 px-3 py-1 border rounded-full text-xs font-semibold uppercase tracking-wide ${verdictBadgeClass}`}
            >
              {report.verdict === 'malicious' || report.verdict === 'suspicious' ? (
                <ShieldAlert className="w-3.5 h-3.5" />
              ) : report.verdict === 'clean' ? (
                <ShieldCheck className="w-3.5 h-3.5" />
              ) : (
                <ShieldQuestion className="w-3.5 h-3.5" />
              )}
              {report.verdict}
            </span>

            {onRefresh && (
              <button
                type="button"
                onClick={onRefresh}
                disabled={refreshing}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 hover:border-cyan-700 text-xs text-slate-300 hover:text-cyan-300 transition cursor-pointer disabled:opacity-50"
                title="Re-fetch OTX and re-run AI comparison"
              >
                {refreshing ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="w-3.5 h-3.5" />
                )}
                {refreshing ? 'Refreshing...' : 'Re-run'}
              </button>
            )}
          </div>
        </div>

        {/* Confidence Score Meter */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400 font-medium">Comparison Confidence</span>
            <span className="font-bold text-cyan-400">{clampedConfidence}%</span>
          </div>
          <div className="w-full h-2 bg-slate-950 border border-slate-800 rounded-full overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${confidenceBarColor}`}
              style={{ width: `${clampedConfidence}%` }}
            />
          </div>
        </div>

        {/* Executive Summary */}
        <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-4 space-y-1.5">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
            Executive Summary
          </h3>
          <p className="text-sm text-slate-200 leading-relaxed">{report.executiveSummary}</p>
        </div>

        {/* Side-by-Side Source Summaries */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Source 1: VirusTotal */}
          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className={`w-2 h-2 rounded-full ${source1Status.dot}`} />
                <h3 className="text-xs font-bold uppercase tracking-wider text-white">
                  {report.source1Summary.provider}
                </h3>
                <span className="text-[10px] text-slate-500">({source1Status.label})</span>
              </div>
              <span
                className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${
                  SOURCE_VERDICT_STYLES[report.source1Summary.verdict] ??
                  SOURCE_VERDICT_STYLES.unknown
                }`}
              >
                {report.source1Summary.verdict}
              </span>
            </div>

            <ul className="space-y-1.5 text-xs text-slate-300">
              {report.source1Summary.keySignals.map((signal, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="text-cyan-400 mt-0.5">•</span>
                  <span>{signal}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* Source 2: AlienVault OTX */}
          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className={`w-2 h-2 rounded-full ${source2Status.dot}`} />
                <h3 className="text-xs font-bold uppercase tracking-wider text-white">
                  {report.source2Summary.provider}
                </h3>
                <span className="text-[10px] text-slate-500">({source2Status.label})</span>
              </div>
              <span
                className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${
                  SOURCE_VERDICT_STYLES[report.source2Summary.verdict] ??
                  SOURCE_VERDICT_STYLES.unknown
                }`}
              >
                {report.source2Summary.verdict}
              </span>
            </div>

            <ul className="space-y-1.5 text-xs text-slate-300">
              {report.source2Summary.keySignals.map((signal, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="text-cyan-400 mt-0.5">•</span>
                  <span>{signal}</span>
                </li>
              ))}
            </ul>

            {/* Saved OTX Enrichment Details */}
            {otx && otx.status === 'ok' && (
              <div className="pt-2 border-t border-slate-800/80 space-y-2.5 text-[11px]">
                {otx.malwareFamilies.length > 0 && (
                  <div>
                    <span className="text-slate-500 block mb-1">Malware Families</span>
                    <div className="flex flex-wrap gap-1.5">
                      {otx.malwareFamilies.slice(0, 6).map((family) => (
                        <span
                          key={family}
                          className="px-2 py-0.5 rounded bg-red-950/50 border border-red-900/70 text-red-300 font-mono text-[10px]"
                        >
                          {family}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {otx.attackIds.length > 0 && (
                  <div>
                    <span className="text-slate-500 block mb-1">MITRE ATT&amp;CK</span>
                    <div className="flex flex-wrap gap-1.5">
                      {otx.attackIds.slice(0, 6).map((id) => (
                        <span
                          key={id}
                          className="px-2 py-0.5 rounded bg-amber-950/40 border border-amber-900/70 text-amber-300 font-mono text-[10px]"
                        >
                          {id}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {otx.validationFlags.length > 0 && (
                  <div>
                    <span className="text-slate-500 block mb-1">Validation / Whitelist Flags</span>
                    <div className="flex flex-wrap gap-1.5">
                      {otx.validationFlags.slice(0, 4).map((flag, idx) => (
                        <span
                          key={`${flag.source}-${idx}`}
                          className="px-2 py-0.5 rounded bg-emerald-950/40 border border-emerald-900/70 text-emerald-300 text-[10px]"
                          title={flag.message}
                        >
                          {flag.name || flag.source}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {otx.pulses.length > 0 && (
                  <div>
                    <span className="text-slate-500 flex items-center gap-1 mb-1">
                      <Radar className="w-3 h-3 text-cyan-400" /> Recent OTX Pulses ({otx.pulseCount})
                    </span>
                    <div className="space-y-1 max-h-28 overflow-y-auto pr-1">
                      {otx.pulses.slice(0, 5).map((pulse, idx) => (
                        <div
                          key={pulse.id || idx}
                          className="text-slate-300 truncate bg-slate-900/70 border border-slate-800/70 rounded px-2 py-1"
                          title={pulse.name}
                        >
                          {pulse.name}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Agreements & Discrepancies */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Agreements */}
          <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-bold uppercase tracking-wider text-emerald-400 flex items-center gap-1.5">
              <CheckCircle className="w-4 h-4" /> Agreements ({report.agreements.length})
            </h3>

            {report.agreements.length === 0 ? (
              <p className="text-xs text-slate-500">
                No direct cross-source agreements recorded for this indicator.
              </p>
            ) : (
              <div className="space-y-2.5">
                {report.agreements.map((item, idx) => (
                  <div
                    key={idx}
                    className="bg-slate-900/80 border border-slate-800 rounded-lg p-3 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] uppercase tracking-wider font-semibold text-emerald-400">
                        {formatCategory(item.category)}
                      </span>
                    </div>
                    <p className="text-xs text-slate-200">{item.summary}</p>
                    {item.evidence.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {item.evidence.map((ev, evIdx) => (
                          <span
                            key={evIdx}
                            className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono"
                          >
                            {ev}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Discrepancies */}
          <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-bold uppercase tracking-wider text-amber-400 flex items-center gap-1.5">
              <AlertTriangle className="w-4 h-4" /> Discrepancies &amp; Conflicts (
              {report.discrepancies.length})
            </h3>

            {report.discrepancies.length === 0 ? (
              <p className="text-xs text-emerald-400/90">
                No conflicts detected between VirusTotal and AlienVault OTX.
              </p>
            ) : (
              <div className="space-y-2.5">
                {report.discrepancies.map((item, idx) => (
                  <div
                    key={idx}
                    className={`bg-slate-900/80 border border-slate-800 border-l-2 ${
                      SEVERITY_BORDER[item.severity] ?? SEVERITY_BORDER.low
                    } rounded-lg p-3 space-y-2 text-xs`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] uppercase tracking-wider font-semibold text-slate-400">
                        {formatCategory(item.category)}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${
                          SEVERITY_BADGE[item.severity] ?? SEVERITY_BADGE.low
                        }`}
                      >
                        {item.severity}
                      </span>
                    </div>
                    <p className="text-slate-200 font-medium">{item.summary}</p>
                    <div className="grid grid-cols-1 gap-1.5 text-[11px] bg-slate-950/70 border border-slate-800/80 rounded p-2">
                      <div>
                        <span className="text-slate-500 font-semibold">VirusTotal: </span>
                        <span className="text-slate-300">{item.source1Claim}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 font-semibold">AlienVault OTX: </span>
                        <span className="text-slate-300">{item.source2Claim}</span>
                      </div>
                    </div>
                    <p className="text-[11px] text-cyan-300/90">
                      <span className="font-semibold text-cyan-400">Guidance: </span>
                      {item.resolutionNote}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default ComparisonReportPanel;
