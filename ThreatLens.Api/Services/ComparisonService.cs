/*
 * File: Services/ComparisonService.cs
 * Purpose:
 *   End-to-end orchestrator for resilient multi-source threat-intelligence scanning and comparison.
 * Responsibilities:
 *   - CreateComparedScanAsync: validates target, queries VirusTotal (API #1) and AlienVault OTX (API #2)
 *     concurrently with independent fault isolation, sends normalized outputs to ComparisonAgentClient,
 *     and atomically persists Scan, DomainScan/IpScan, OtxScan, and ScanComparisonReport to SQL Server.
 *   - CompareExistingScanAsync / CompareExistingScanForAdminAsync: returns cached SQL Server comparison
 *     reports without external calls (unless refresh=true), or enriches existing scans without re-calling VirusTotal.
 * Inputs / Outputs & Key Dependencies:
 *   - Depends on ThreatLensContext, VirusTotalService, OtxService, ComparisonAgentClient,
 *     LocalComparisonReportBuilder, and TargetValidator.
 *   - Persists into Scans, DomainScans, IpScans, OtxScans, and ScanComparisonReports.
 * Failure / Fallback Behavior:
 *   - Only fails the scan (HTTP 502/504 via ComparisonAgentException) when BOTH VirusTotal and OTX fail hard.
 *   - If one external API fails/times out, preserves the healthy API's data and generates a partial report.
 *   - If Cloudflare Agent is unreachable, times out, returns 5xx, or returns malformed JSON, transparently
 *     falls back to LocalComparisonReportBuilder (generationMode="local-fallback") and still saves to SQL Server.
 */

using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ThreatLens.Api.Data;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;
using ThreatLens.Api.Models.VirusTotal;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Orchestrates parallel VirusTotal + AlienVault OTX lookups, Cloudflare Agent synthesis,
    /// deterministic local fallback, and SQL Server persistence for comparison reports.
    /// </summary>
    public class ComparisonService
    {
        private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

        private readonly ThreatLensContext _context;
        private readonly VirusTotalService _virusTotalService;
        private readonly OtxService _otxService;
        private readonly ComparisonAgentClient _agentClient;
        private readonly ILogger<ComparisonService> _logger;

        public ComparisonService(
            ThreatLensContext context,
            VirusTotalService virusTotalService,
            OtxService otxService,
            ComparisonAgentClient agentClient,
            ILogger<ComparisonService> logger)
        {
            _context = context;
            _virusTotalService = virusTotalService;
            _otxService = otxService;
            _agentClient = agentClient;
            _logger = logger;
        }

        /// <summary>
        /// Runs VirusTotal and AlienVault OTX concurrently, generates a comparison report (via Cloudflare Agent
        /// or local deterministic fallback), and persists all scan and report tables to SQL Server.
        /// </summary>
        public async Task<Scan?> CreateComparedScanAsync(
            string? target,
            string userId,
            CancellationToken cancellationToken = default)
        {
            var targetType = TargetValidator.GetTargetType(target);
            if (targetType == null)
                return null;

            var normalizedTarget = target!.Trim();

            var vtTask = FetchVirusTotalSafeAsync(normalizedTarget, targetType.Value, cancellationToken);
            var otxTask = _otxService.GetNormalizedReportSafeAsync(normalizedTarget, targetType.Value, cancellationToken);

            await Task.WhenAll(vtTask, otxTask);

            var vt = await vtTask;
            var otx = await otxTask;

            var vtHardFailed = IsHardFailureStatus(vt.Status);
            var otxHardFailed = IsHardFailureStatus(otx.Status);

            if (vtHardFailed && otxHardFailed)
            {
                var statusCode = vt.Status == "timeout" && otx.Status == "timeout" ? 504 : 502;
                throw new ComparisonAgentException(
                    "Both VirusTotal and AlienVault OTX failed to respond. Please try again later.",
                    statusCode);
            }

            var scan = new Scan
            {
                Target = normalizedTarget,
                TargetType = targetType.Value,
                CreatedAtUtc = DateTime.UtcNow,
                Reputation = vt.Reputation,
                MaliciousDetections = vt.Stats?.Malicious,
                SuspiciousDetections = vt.Stats?.Suspicious,
                HarmlessDetections = vt.Stats?.Harmless,
                UndetectedDetections = vt.Stats?.Undetected,
                UserId = userId,
                DomainScan = vt.DomainScan,
                IpScan = vt.IpScan,
                OtxScan = OtxService.ToEntity(otx)
            };

            var agentResult = await RunAgentOrLocalFallbackAsync(
                scan,
                vt.Status,
                vt.ErrorMessage,
                otx,
                cancellationToken);

            scan.ComparisonReport = ToComparisonEntity(agentResult);

            _context.Scans.Add(scan);
            await _context.SaveChangesAsync(cancellationToken);

            _logger.LogInformation(
                "User {UserId} created multi-source compared scan {ScanId} ({Target}, verdict={Verdict}, mode={Mode}, partial={IsPartial})",
                userId,
                scan.Id,
                scan.Target,
                scan.ComparisonReport.Verdict,
                scan.ComparisonReport.GenerationMode,
                scan.ComparisonReport.IsPartial);

            return scan;
        }

        /// <summary>
        /// Returns the saved comparison report for a caller-owned scan, or enriches/re-compares it
        /// using saved VirusTotal data plus AlienVault OTX when missing or when refresh is true.
        /// </summary>
        public async Task<Scan?> CompareExistingScanAsync(
            int scanId,
            string userId,
            bool refresh = false,
            CancellationToken cancellationToken = default)
        {
            var scan = await _context.Scans
                .Include(s => s.DomainScan)
                .Include(s => s.IpScan)
                .Include(s => s.OtxScan)
                .Include(s => s.ComparisonReport)
                .FirstOrDefaultAsync(s => s.Id == scanId && s.UserId == userId, cancellationToken);

            if (scan == null)
                return null;

            return await EnrichAndCompareScanAsync(scan, refresh, cancellationToken);
        }

        /// <summary>
        /// Admin-scoped variant of existing-scan comparison returning the scan paired with its owner's email.
        /// </summary>
        public async Task<AdminScanItem?> CompareExistingScanForAdminAsync(
            int scanId,
            bool refresh = false,
            CancellationToken cancellationToken = default)
        {
            var scan = await _context.Scans
                .Include(s => s.DomainScan)
                .Include(s => s.IpScan)
                .Include(s => s.OtxScan)
                .Include(s => s.ComparisonReport)
                .FirstOrDefaultAsync(s => s.Id == scanId, cancellationToken);

            if (scan == null)
                return null;

            await EnrichAndCompareScanAsync(scan, refresh, cancellationToken);

            var email = await _context.Users
                .Where(u => u.Id == scan.UserId)
                .Select(u => u.Email)
                .FirstOrDefaultAsync(cancellationToken);

            return new AdminScanItem(scan, email);
        }

        private async Task<Scan> EnrichAndCompareScanAsync(
            Scan scan,
            bool refresh,
            CancellationToken cancellationToken)
        {
            if (scan.ComparisonReport != null && !refresh)
            {
                return scan;
            }

            OtxNormalizedData otxData;
            var shouldFetchOtx = scan.OtxScan == null
                || refresh
                || IsHardFailureStatus(scan.OtxScan.Status);

            if (shouldFetchOtx)
            {
                otxData = await _otxService.GetNormalizedReportSafeAsync(
                    scan.Target,
                    scan.TargetType,
                    cancellationToken);

                UpsertOtxEntity(scan, otxData);
            }
            else
            {
                otxData = FromOtxEntity(scan.Target, scan.OtxScan!);
            }

            var hasVtData = scan.Reputation.HasValue
                || scan.MaliciousDetections.HasValue
                || scan.SuspiciousDetections.HasValue
                || scan.HarmlessDetections.HasValue
                || scan.UndetectedDetections.HasValue
                || scan.DomainScan != null
                || scan.IpScan != null;

            var vtStatus = hasVtData ? "ok" : "error";
            var vtError = hasVtData ? null : "VirusTotal data was unavailable during the original scan.";

            var agentResult = await RunAgentOrLocalFallbackAsync(
                scan,
                vtStatus,
                vtError,
                otxData,
                cancellationToken);

            UpsertComparisonEntity(scan, agentResult);

            await _context.SaveChangesAsync(cancellationToken);

            return scan;
        }

        private async Task<ComparisonAgentResult> RunAgentOrLocalFallbackAsync(
            Scan scan,
            string vtStatus,
            string? vtError,
            OtxNormalizedData otx,
            CancellationToken cancellationToken)
        {
            var agentRequest = BuildAgentRequest(scan, vtStatus, vtError, otx);

            try
            {
                return await _agentClient.CompareAsync(agentRequest, cancellationToken);
            }
            catch (ComparisonAgentException ex)
            {
                _logger.LogWarning(
                    ex,
                    "Cloudflare comparison agent unavailable for {Target} ({StatusCode}); using local deterministic fallback.",
                    scan.Target,
                    ex.StatusCode);

                return LocalComparisonReportBuilder.Build(scan, vtStatus, vtError, otx, ex.Message);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    ex,
                    "Unexpected error contacting Cloudflare comparison agent for {Target}; using local deterministic fallback.",
                    scan.Target);

                return LocalComparisonReportBuilder.Build(
                    scan,
                    vtStatus,
                    vtError,
                    otx,
                    "The comparison agent encountered an unexpected error; generated locally.");
            }
        }

        private async Task<VtFetchOutcome> FetchVirusTotalSafeAsync(
            string normalizedTarget,
            TargetType targetType,
            CancellationToken cancellationToken)
        {
            try
            {
                if (targetType == TargetType.Domain)
                {
                    var report = await _virusTotalService.GetDomainReportAsync(normalizedTarget, cancellationToken);
                    var attributes = report.Data?.Attributes;
                    if (attributes == null)
                    {
                        return new VtFetchOutcome(
                            "error",
                            "VirusTotal returned an empty domain report.",
                            null,
                            null,
                            null,
                            null);
                    }

                    var domainScan = new DomainScan
                    {
                        Registrar = attributes.Registrar,
                        Tld = attributes.Tld,
                        CreationDateUtc = FromUnixSeconds(attributes.CreationDate)
                    };

                    return new VtFetchOutcome(
                        "ok",
                        null,
                        attributes.Reputation,
                        attributes.LastAnalysisStats,
                        domainScan,
                        null);
                }
                else
                {
                    var report = await _virusTotalService.GetIpReportAsync(normalizedTarget, cancellationToken);
                    var attributes = report.Data?.Attributes;
                    if (attributes == null)
                    {
                        return new VtFetchOutcome(
                            "error",
                            "VirusTotal returned an empty IP report.",
                            null,
                            null,
                            null,
                            null);
                    }

                    var ipScan = new IpScan
                    {
                        Country = attributes.Country,
                        AsOwner = attributes.AsOwner,
                        Asn = attributes.Asn,
                        Network = attributes.Network
                    };

                    return new VtFetchOutcome(
                        "ok",
                        null,
                        attributes.Reputation,
                        attributes.LastAnalysisStats,
                        null,
                        ipScan);
                }
            }
            catch (VirusTotalException ex)
            {
                var status = ex.StatusCode switch
                {
                    422 => "not_found",
                    429 => "rate_limited",
                    504 => "timeout",
                    _ => "error"
                };

                _logger.LogWarning(ex, "VirusTotal degraded during multi-source compare ({Status}) for {Target}", status, normalizedTarget);
                return new VtFetchOutcome(status, ex.Message, null, null, null, null);
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError(ex, "VirusTotal is not configured during multi-source compare for {Target}", normalizedTarget);
                return new VtFetchOutcome("error", "VirusTotal API key is not configured.", null, null, null, null);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "Unexpected VirusTotal failure during multi-source compare for {Target}", normalizedTarget);
                return new VtFetchOutcome("error", "VirusTotal is currently unavailable.", null, null, null, null);
            }
        }

        private static object BuildAgentRequest(
            Scan scan,
            string vtStatus,
            string? vtError,
            OtxNormalizedData otx)
        {
            string vtVerdict = vtStatus != "ok"
                ? "unknown"
                : (scan.MaliciousDetections ?? 0) > 0
                    ? "malicious"
                    : (scan.SuspiciousDetections ?? 0) > 0
                        ? "suspicious"
                        : "clean";

            return new
            {
                target = scan.Target,
                targetType = scan.TargetType.ToString(),
                source1 = new
                {
                    provider = "VirusTotal",
                    status = vtStatus,
                    errorMessage = vtError,
                    reputation = scan.Reputation,
                    maliciousDetections = scan.MaliciousDetections,
                    suspiciousDetections = scan.SuspiciousDetections,
                    harmlessDetections = scan.HarmlessDetections,
                    undetectedDetections = scan.UndetectedDetections,
                    domain = scan.DomainScan == null
                        ? null
                        : new
                        {
                            registrar = scan.DomainScan.Registrar,
                            tld = scan.DomainScan.Tld,
                            creationDateUtc = scan.DomainScan.CreationDateUtc?.ToString("O")
                        },
                    ip = scan.IpScan == null
                        ? null
                        : new
                        {
                            country = scan.IpScan.Country,
                            asOwner = scan.IpScan.AsOwner,
                            asn = scan.IpScan.Asn,
                            network = scan.IpScan.Network
                        },
                    derivedVerdict = vtVerdict
                },
                source2 = new
                {
                    provider = "AlienVault OTX",
                    status = otx.Status,
                    errorMessage = otx.ErrorMessage,
                    indicatorType = otx.IndicatorType,
                    pulseCount = otx.PulseCount,
                    reputation = otx.Reputation,
                    countryCode = otx.CountryCode,
                    asn = otx.Asn,
                    derivedVerdict = otx.DerivedVerdict,
                    pulses = otx.Pulses,
                    adversaries = otx.Adversaries,
                    malwareFamilies = otx.MalwareFamilies,
                    attackIds = otx.AttackIds,
                    tags = otx.Tags,
                    validationFlags = otx.ValidationFlags
                }
            };
        }

        private static void UpsertOtxEntity(Scan scan, OtxNormalizedData data)
        {
            var fresh = OtxService.ToEntity(data);
            if (scan.OtxScan == null)
            {
                fresh.ScanId = scan.Id;
                scan.OtxScan = fresh;
                return;
            }

            scan.OtxScan.Status = fresh.Status;
            scan.OtxScan.ErrorMessage = fresh.ErrorMessage;
            scan.OtxScan.IndicatorType = fresh.IndicatorType;
            scan.OtxScan.PulseCount = fresh.PulseCount;
            scan.OtxScan.Reputation = fresh.Reputation;
            scan.OtxScan.CountryCode = fresh.CountryCode;
            scan.OtxScan.Asn = fresh.Asn;
            scan.OtxScan.DerivedVerdict = fresh.DerivedVerdict;
            scan.OtxScan.NormalizedJson = fresh.NormalizedJson;
            scan.OtxScan.RawResponseJson = fresh.RawResponseJson;
            scan.OtxScan.RetrievedAtUtc = fresh.RetrievedAtUtc;
        }

        private static ScanComparisonReport ToComparisonEntity(ComparisonAgentResult result)
        {
            var summary = result.Report.ExecutiveSummary ?? string.Empty;
            if (summary.Length > 2000)
                summary = summary[..2000];

            return new ScanComparisonReport
            {
                Verdict = result.Report.Verdict,
                ConfidenceScore = Math.Clamp(result.Report.ConfidenceScore, 0, 100),
                ExecutiveSummary = summary,
                IsPartial = result.Report.IsPartial,
                GenerationMode = result.GenerationMode,
                ModelUsed = result.ModelUsed,
                ReportJson = result.RawReportJson,
                GeneratedAtUtc = result.Report.GeneratedAt == default
                    ? DateTime.UtcNow
                    : result.Report.GeneratedAt.ToUniversalTime()
            };
        }

        private static void UpsertComparisonEntity(Scan scan, ComparisonAgentResult result)
        {
            var fresh = ToComparisonEntity(result);
            if (scan.ComparisonReport == null)
            {
                fresh.ScanId = scan.Id;
                scan.ComparisonReport = fresh;
                return;
            }

            scan.ComparisonReport.Verdict = fresh.Verdict;
            scan.ComparisonReport.ConfidenceScore = fresh.ConfidenceScore;
            scan.ComparisonReport.ExecutiveSummary = fresh.ExecutiveSummary;
            scan.ComparisonReport.IsPartial = fresh.IsPartial;
            scan.ComparisonReport.GenerationMode = fresh.GenerationMode;
            scan.ComparisonReport.ModelUsed = fresh.ModelUsed;
            scan.ComparisonReport.ReportJson = fresh.ReportJson;
            scan.ComparisonReport.GeneratedAtUtc = fresh.GeneratedAtUtc;
        }

        private static OtxNormalizedData FromOtxEntity(string target, OtxScan entity)
        {
            OtxNormalizedPayload? payload = null;
            if (!string.IsNullOrWhiteSpace(entity.NormalizedJson))
            {
                try
                {
                    payload = JsonSerializer.Deserialize<OtxNormalizedPayload>(entity.NormalizedJson, JsonOptions);
                }
                catch (JsonException)
                {
                    payload = null;
                }
            }

            return new OtxNormalizedData
            {
                Status = entity.Status,
                ErrorMessage = entity.ErrorMessage,
                Indicator = target,
                IndicatorType = entity.IndicatorType,
                PulseCount = entity.PulseCount,
                Reputation = entity.Reputation,
                CountryCode = entity.CountryCode,
                Asn = entity.Asn,
                DerivedVerdict = entity.DerivedVerdict,
                Pulses = payload?.Pulses ?? new List<OtxPulseSummary>(),
                Adversaries = payload?.Adversaries ?? new List<string>(),
                MalwareFamilies = payload?.MalwareFamilies ?? new List<string>(),
                AttackIds = payload?.AttackIds ?? new List<string>(),
                Tags = payload?.Tags ?? new List<string>(),
                ValidationFlags = payload?.ValidationFlags ?? new List<OtxValidationFlag>(),
                RawResponseJson = entity.RawResponseJson,
                RetrievedAtUtc = entity.RetrievedAtUtc
            };
        }

        private static bool IsHardFailureStatus(string status) =>
            status is "timeout" or "rate_limited" or "error";

        private static DateTime? FromUnixSeconds(long? seconds) =>
            seconds.HasValue
                ? DateTimeOffset.FromUnixTimeSeconds(seconds.Value).UtcDateTime
                : null;

        private sealed record VtFetchOutcome(
            string Status,
            string? ErrorMessage,
            int? Reputation,
            VirusTotalAnalysisStats? Stats,
            DomainScan? DomainScan,
            IpScan? IpScan);
    }
}
