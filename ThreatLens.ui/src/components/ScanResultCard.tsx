import React from 'react';
import type { ScanDetailDto } from '../types/threatlens';
import { ShieldCheck, ShieldAlert, Globe, Server, Calendar, Hash, MapPin, Network } from 'lucide-react';

export const ScanResultCard: React.FC<{ scan: ScanDetailDto }> = ({ scan }) => {
  const hasVtStats =
    scan.reputation !== null && scan.reputation !== undefined ||
    scan.maliciousDetections !== null && scan.maliciousDetections !== undefined ||
    scan.suspiciousDetections !== null && scan.suspiciousDetections !== undefined ||
    scan.harmlessDetections !== null && scan.harmlessDetections !== undefined ||
    scan.undetectedDetections !== null && scan.undetectedDetections !== undefined;

  const vtStatus = scan.comparisonReport?.source1Summary?.status;
  const isVtUnavailable =
    (!hasVtStats && !scan.domain && !scan.ip) ||
    (vtStatus !== undefined && vtStatus !== 'ok');

  const isMalicious = !isVtUnavailable && (scan.maliciousDetections ?? 0) > 0;
  const isSuspicious = !isVtUnavailable && (scan.suspiciousDetections ?? 0) > 0;

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-2xl space-y-6">
      {/* Header Info */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-cyan-950 text-cyan-400 border border-cyan-800">
            {scan.targetType === 'Domain' ? <Globe className="w-6 h-6" /> : <Server className="w-6 h-6" />}
          </div>
          <div>
            <h2 className="text-xl font-bold tracking-tight text-white">{scan.target}</h2>
            <p className="text-xs text-slate-400">
              Type: <span className="text-slate-300 font-medium">{scan.targetType}</span> • Scanned on {new Date(scan.createdAt).toLocaleDateString('en-GB', { hour: '2-digit', minute: '2-digit' }).replace(/\//g, '.')}
            </p>
          </div>
        </div>

        {/* Threat Status Badge */}
        <div className="flex items-center gap-2">
          {isVtUnavailable ? (
            <span className="flex items-center gap-1.5 px-3 py-1 bg-amber-950/70 text-amber-300 border border-amber-800 rounded-full text-xs font-semibold">
              <ShieldAlert className="w-4 h-4" /> VIRUSTOTAL UNAVAILABLE
            </span>
          ) : isMalicious ? (
            <span className="flex items-center gap-1.5 px-3 py-1 bg-red-950 text-red-400 border border-red-800 rounded-full text-xs font-semibold">
              <ShieldAlert className="w-4 h-4" /> MALICIOUS TARGET
            </span>
          ) : isSuspicious ? (
            <span className="flex items-center gap-1.5 px-3 py-1 bg-amber-950 text-amber-400 border border-amber-800 rounded-full text-xs font-semibold">
              <ShieldAlert className="w-4 h-4" /> SUSPICIOUS
            </span>
          ) : (
            <span className="flex items-center gap-1.5 px-3 py-1 bg-emerald-950 text-emerald-400 border border-emerald-800 rounded-full text-xs font-semibold">
              <ShieldCheck className="w-4 h-4" /> NO IMMEDIATE THREAT
            </span>
          )}
        </div>
      </div>

      {isVtUnavailable && (
        <div className="p-3 rounded-lg bg-amber-950/30 border border-amber-800/60 text-amber-200 text-xs">
          VirusTotal did not return data for this target. Check the AlienVault OTX and comparison report below for available threat intelligence.
        </div>
      )}

      {/* Detection Grid */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800 text-center">
          <span className="text-xs text-slate-500 uppercase font-bold tracking-wider">Reputation</span>
          <p className="text-lg font-bold text-cyan-400">{scan.reputation ?? 'N/A'}</p>
        </div>
        <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800 text-center">
          <span className="text-xs text-red-400 uppercase font-bold tracking-wider">Malicious</span>
          <p className="text-lg font-bold text-red-400">
            {isVtUnavailable ? 'N/A' : (scan.maliciousDetections ?? 0)}
          </p>
        </div>
        <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800 text-center">
          <span className="text-xs text-amber-400 uppercase font-bold tracking-wider">Suspicious</span>
          <p className="text-lg font-bold text-amber-400">
            {isVtUnavailable ? 'N/A' : (scan.suspiciousDetections ?? 0)}
          </p>
        </div>
        <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800 text-center">
          <span className="text-xs text-emerald-400 uppercase font-bold tracking-wider">Harmless</span>
          <p className="text-lg font-bold text-emerald-400">
            {isVtUnavailable ? 'N/A' : (scan.harmlessDetections ?? 0)}
          </p>
        </div>
        <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800 text-center">
          <span className="text-xs text-slate-400 uppercase font-bold tracking-wider">Undetected</span>
          <p className="text-lg font-bold text-slate-300">
            {isVtUnavailable ? 'N/A' : (scan.undetectedDetections ?? 0)}
          </p>
        </div>
      </div>

      {/* Conditional Domain Details */}
      {scan.domain && (
        <div className="bg-slate-950/80 border border-slate-800/80 rounded-lg p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider flex items-center gap-2">
            <Globe className="w-4 h-4" /> Domain WHOIS & Registration
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
            <div>
              <span className="text-slate-500 text-xs block">Registrar</span>
              <span className="font-medium text-slate-200">{scan.domain.registrar || 'Unknown'}</span>
            </div>
            <div>
              <span className="text-slate-500 text-xs block">TLD</span>
              <span className="font-medium text-slate-200">{scan.domain.tld || 'Unknown'}</span>
            </div>
            <div>
              <span className="text-slate-500 text-xs block flex items-center gap-1">
                <Calendar className="w-3 h-3" /> Created Date
              </span>
              <span className="font-medium text-slate-200">
                {scan.domain.creationDateUtc ?new Date(scan.domain.creationDateUtc).toLocaleDateString('en-GB').replace(/\//g, '.') : 'N/A'}
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Conditional IP Details */}
      {scan.ip && (
        <div className="bg-slate-950/80 border border-slate-800/80 rounded-lg p-4 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider flex items-center gap-2">
            <Server className="w-4 h-4" /> IP Infrastructure & ASN
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-sm">
            <div>
              <span className="text-slate-500 text-xs block flex items-center gap-1">
                <MapPin className="w-3 h-3" /> Country
              </span>
              <span className="font-medium text-slate-200">{scan.ip.country || 'Unknown'}</span>
            </div>
            <div>
              <span className="text-slate-500 text-xs block">AS Owner</span>
              <span className="font-medium text-slate-200">{scan.ip.asOwner || 'Unknown'}</span>
            </div>
            <div>
              <span className="text-slate-500 text-xs block flex items-center gap-1">
                <Hash className="w-3 h-3" /> ASN
              </span>
              <span className="font-medium text-slate-200">{scan.ip.asn ?? 'N/A'}</span>
            </div>
            <div>
              <span className="text-slate-500 text-xs block flex items-center gap-1">
                <Network className="w-3 h-3" /> CIDR / Network
              </span>
              <span className="font-mono text-xs text-slate-200">{scan.ip.network || 'N/A'}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};