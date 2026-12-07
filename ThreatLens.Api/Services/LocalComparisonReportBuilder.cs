/*
 * File: Services/LocalComparisonReportBuilder.cs
 * Purpose:
 *   Pure C# deterministic fallback comparison report generator ensuring ThreatLens.Api can always
 *   produce and save a valid ComparisonReportDto even when cloudflare-agent is down or misbehaving.
 * Responsibilities:
 *   - Evaluates available VirusTotal (API #1) and AlienVault OTX (API #2) data using rule-based analysis.
 *   - Builds Source1Summary, Source2Summary, Agreements (verdict & IP geo/ASN matches), Discrepancies
 *     (source_unavailable, coverage_gap, verdict_conflict, OTX false_positive_signal, infrastructure_mismatch),
 *     overall Verdict, capped ConfidenceScore, and a factual ExecutiveSummary.
 *   - Marks GenerationMode="local-fallback", records FallbackReason, and serializes canonical JSON.
 * Inputs / Outputs & Key Dependencies:
 *   - Inputs: Scan (+ DomainScan/IpScan), VT status/error, OtxNormalizedData, fallbackReason.
 *   - Output: ComparisonAgentResult ready for persistence in ScanComparisonReports.
 *   - Invoked by ComparisonService when ComparisonAgentClient throws or returns malformed data.
 * Failure / Fallback Behavior:
 *   - Pure in-memory deterministic builder with zero external network calls; never throws on missing fields.
 */

using System.Text.Json;
using System.Text.RegularExpressions;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Deterministic local fallback generator producing schema-valid comparison reports when cloudflare-agent is unavailable.
    /// </summary>
    public static class LocalComparisonReportBuilder
    {
        private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

        /// <summary>
        /// Builds a deterministic ComparisonAgentResult from 1 or both external API results with GenerationMode="local-fallback".
        /// </summary>
        public static ComparisonAgentResult Build(
            Scan scan,
            string vtStatus,
            string? vtError,
            OtxNormalizedData otx,
            string fallbackReason)
        {
            var vtDegraded = IsDegradedStatus(vtStatus) || vtStatus == "not_found";
            var otxDegraded = IsDegradedStatus(otx.Status);
            var isPartial = vtDegraded || otxDegraded;

            var vtVerdict = DeriveVtVerdict(scan, vtStatus);
            var otxVerdict = DeriveOtxVerdict(otx);

            var source1Summary = BuildSource1Summary(scan, vtStatus, vtError, vtVerdict);
            var source2Summary = BuildSource2Summary(otx, otxVerdict);

            var agreements = new List<ComparisonAgreementDto>();
            var discrepancies = new List<ComparisonDiscrepancyDto>();

            if (vtDegraded)
            {
                discrepancies.Add(new ComparisonDiscrepancyDto
                {
                    Category = "source_unavailable",
                    Severity = "high",
                    Summary = $"VirusTotal data is unavailable ({vtStatus}); assessment relies on AlienVault OTX.",
                    Source1Claim = vtError ?? $"VirusTotal returned '{vtStatus}'.",
                    Source2Claim = $"AlienVault OTX status is '{otx.Status}' with verdict '{otxVerdict}'.",
                    ResolutionNote = "Re-run comparison later once VirusTotal responds to confirm multi-vendor consensus."
                });
            }

            if (otxDegraded)
            {
                discrepancies.Add(new ComparisonDiscrepancyDto
                {
                    Category = "source_unavailable",
                    Severity = "medium",
                    Summary = $"AlienVault OTX data is unavailable ({otx.Status}); assessment relies on VirusTotal.",
                    Source1Claim = $"VirusTotal status is '{vtStatus}' with verdict '{vtVerdict}'.",
                    Source2Claim = otx.ErrorMessage ?? $"AlienVault OTX returned '{otx.Status}'.",
                    ResolutionNote = "Re-run comparison once AlienVault OTX is reachable to cross-check pulse and campaign context."
                });
            }

            var hasBenignValidation = HasBenignValidation(otx);

            if (!vtDegraded && !otxDegraded)
            {
                if (vtVerdict == otxVerdict && vtVerdict != "unknown")
                {
                    agreements.Add(new ComparisonAgreementDto
                    {
                        Category = "verdict",
                        Summary = $"Both VirusTotal and AlienVault OTX assess {scan.Target} as {vtVerdict}.",
                        Evidence = new List<string>
                        {
                            $"VirusTotal: {scan.MaliciousDetections ?? 0} malicious, {scan.SuspiciousDetections ?? 0} suspicious detections",
                            $"AlienVault OTX: {otx.PulseCount} threat pulse{(otx.PulseCount == 1 ? "" : "s")}"
                        }
                    });
                }
                else if ((vtVerdict is "malicious" or "suspicious") && otxVerdict == "clean")
                {
                    discrepancies.Add(new ComparisonDiscrepancyDto
                    {
                        Category = "coverage_gap",
                        Severity = vtVerdict == "malicious" ? "high" : "medium",
                        Summary = "VirusTotal flags detections while AlienVault OTX has no threat pulses for this target.",
                        Source1Claim = $"VirusTotal reports {scan.MaliciousDetections ?? 0} malicious and {scan.SuspiciousDetections ?? 0} suspicious detections.",
                        Source2Claim = otx.Status == "not_found"
                            ? "AlienVault OTX has no indexed record for this indicator."
                            : "AlienVault OTX reports 0 community threat pulses.",
                        ResolutionNote = "May represent a newly detected indicator not yet published to OTX pulses, or isolated AV vendor false positives; verify with internal telemetry."
                    });
                }
                else if (vtVerdict == "clean" && (otxVerdict is "malicious" or "suspicious"))
                {
                    var tagSnippet = otx.Tags.Count > 0
                        ? $" tagged: {string.Join(", ", otx.Tags.Take(4))}"
                        : string.Empty;

                    discrepancies.Add(new ComparisonDiscrepancyDto
                    {
                        Category = hasBenignValidation ? "false_positive_signal" : "verdict_conflict",
                        Severity = hasBenignValidation ? "low" : "high",
                        Summary = hasBenignValidation
                            ? "AlienVault OTX lists pulses for this target, but also includes benign/CDN validation flags while VirusTotal reports 0 detections."
                            : "AlienVault OTX links this target to community threat pulses while VirusTotal reports 0 malicious detections.",
                        Source1Claim = $"VirusTotal reports 0 malicious detections ({scan.HarmlessDetections ?? 0} harmless).",
                        Source2Claim = $"AlienVault OTX references {otx.PulseCount} threat pulse(s){tagSnippet}.",
                        ResolutionNote = hasBenignValidation
                            ? "Likely shared CDN or high-traffic infrastructure; do not block solely on broad community pulses."
                            : "Investigate linked OTX pulses for early-stage C2 or phishing activity not yet flagged by AV engines."
                    });
                }
                else if (vtVerdict != otxVerdict)
                {
                    discrepancies.Add(new ComparisonDiscrepancyDto
                    {
                        Category = "verdict_conflict",
                        Severity = "medium",
                        Summary = $"Sources differ in severity: VirusTotal rates the target '{vtVerdict}' while AlienVault OTX rates it '{otxVerdict}'.",
                        Source1Claim = $"VirusTotal: {scan.MaliciousDetections ?? 0} malicious, {scan.SuspiciousDetections ?? 0} suspicious.",
                        Source2Claim = $"AlienVault OTX: {otx.PulseCount} pulse(s), derived verdict '{otxVerdict}'.",
                        ResolutionNote = "Review both vendor detections and pulse recency/context to judge operational impact."
                    });
                }

                if ((vtVerdict is "malicious" or "suspicious") && hasBenignValidation)
                {
                    var flags = otx.ValidationFlags
                        .Select(v => !string.IsNullOrWhiteSpace(v.Name) ? v.Name : v.Message)
                        .Where(v => !string.IsNullOrWhiteSpace(v))
                        .Take(3);

                    discrepancies.Add(new ComparisonDiscrepancyDto
                    {
                        Category = "false_positive_signal",
                        Severity = "medium",
                        Summary = "AlienVault OTX flags known-benign or shared-infrastructure validation markers despite VirusTotal detections.",
                        Source1Claim = $"VirusTotal reports {scan.MaliciousDetections ?? 0} malicious / {scan.SuspiciousDetections ?? 0} suspicious flags.",
                        Source2Claim = $"OTX validation flags: {string.Join("; ", flags)}.",
                        ResolutionNote = "Treat broad IP/domain blocks with caution; verify specific URLs, hosts, or paths before blocking."
                    });
                }

                if (scan.TargetType == TargetType.IpAddress && scan.IpScan != null)
                {
                    var vtCountry = scan.IpScan.Country?.Trim().ToUpperInvariant();
                    var otxCountry = otx.CountryCode?.Trim().ToUpperInvariant();
                    var vtAsn = scan.IpScan.Asn;
                    var otxAsn = ExtractNumericAsn(otx.Asn);

                    if (!string.IsNullOrEmpty(vtCountry) && !string.IsNullOrEmpty(otxCountry) && vtCountry == otxCountry)
                    {
                        var evidence = new List<string> { $"Country: {vtCountry}" };
                        var asnMatches = vtAsn.HasValue && otxAsn.HasValue && vtAsn.Value == otxAsn.Value;
                        if (asnMatches)
                            evidence.Add($"ASN: AS{vtAsn!.Value}");

                        agreements.Add(new ComparisonAgreementDto
                        {
                            Category = "infrastructure",
                            Summary = $"Both sources agree on IP geolocation{(asnMatches ? " and ASN ownership" : string.Empty)}.",
                            Evidence = evidence
                        });
                    }
                    else if (!string.IsNullOrEmpty(vtCountry) && !string.IsNullOrEmpty(otxCountry) && vtCountry != otxCountry)
                    {
                        discrepancies.Add(new ComparisonDiscrepancyDto
                        {
                            Category = "infrastructure_mismatch",
                            Severity = "low",
                            Summary = "Geolocation country codes differ between VirusTotal and AlienVault OTX.",
                            Source1Claim = $"VirusTotal reports country '{vtCountry}'.",
                            Source2Claim = $"AlienVault OTX reports country '{otxCountry}'.",
                            ResolutionNote = "Common for anycast or recently reallocated IP blocks; rely on WHOIS/RIR allocation records if geo-fencing."
                        });
                    }

                    if (vtAsn.HasValue && otxAsn.HasValue && vtAsn.Value != otxAsn.Value)
                    {
                        discrepancies.Add(new ComparisonDiscrepancyDto
                        {
                            Category = "infrastructure_mismatch",
                            Severity = "low",
                            Summary = "ASN numbers differ between VirusTotal and AlienVault OTX.",
                            Source1Claim = $"VirusTotal reports AS{vtAsn.Value}.",
                            Source2Claim = $"AlienVault OTX reports AS{otxAsn.Value}.",
                            ResolutionNote = "IP prefix may have changed BGP announcements recently; check current routing tables."
                        });
                    }
                }
            }

            var (verdict, confidence) = ComputeVerdictAndConfidence(
                vtDegraded,
                otxDegraded,
                vtVerdict,
                otxVerdict,
                hasBenignValidation);

            var summary = BuildExecutiveSummary(
                scan,
                vtStatus,
                vtDegraded,
                otxDegraded,
                vtVerdict,
                otxVerdict,
                otx,
                verdict);

            var report = new ComparisonReportDto
            {
                Target = scan.Target,
                TargetType = scan.TargetType.ToString(),
                ExecutiveSummary = summary,
                Verdict = verdict,
                ConfidenceScore = confidence,
                Agreements = agreements,
                Discrepancies = discrepancies,
                Source1Summary = source1Summary,
                Source2Summary = source2Summary,
                IsPartial = isPartial,
                GenerationMode = "local-fallback",
                FallbackReason = fallbackReason,
                GeneratedAt = DateTime.UtcNow
            };

            var rawJson = JsonSerializer.Serialize(report, JsonOptions);

            return new ComparisonAgentResult(report, rawJson, "local-fallback", null);
        }

        private static (string Verdict, int Confidence) ComputeVerdictAndConfidence(
            bool vtDegraded,
            bool otxDegraded,
            string vtVerdict,
            string otxVerdict,
            bool hasBenignValidation)
        {
            var ceiling = vtDegraded || otxDegraded ? 60 : 75;

            string verdict;
            int confidence;

            if (vtDegraded && otxDegraded)
            {
                verdict = "inconclusive";
                confidence = 10;
            }
            else if (vtDegraded)
            {
                verdict = otxVerdict == "unknown" ? "inconclusive" : otxVerdict;
                confidence = 48;
            }
            else if (otxDegraded)
            {
                verdict = vtVerdict == "unknown" ? "inconclusive" : vtVerdict;
                confidence = 52;
            }
            else if (vtVerdict == otxVerdict)
            {
                verdict = vtVerdict == "unknown" ? "inconclusive" : vtVerdict;
                confidence = vtVerdict == "malicious" ? 75 : vtVerdict == "clean" ? 72 : 66;
            }
            else if (vtVerdict == "malicious" || otxVerdict == "malicious")
            {
                verdict = vtVerdict == "clean" && hasBenignValidation ? "suspicious" : "malicious";
                confidence = 60;
            }
            else if (vtVerdict == "suspicious" || otxVerdict == "suspicious")
            {
                verdict = "suspicious";
                confidence = 58;
            }
            else
            {
                verdict = "inconclusive";
                confidence = 45;
            }

            return (verdict, Math.Min(confidence, ceiling));
        }

        private static string BuildExecutiveSummary(
            Scan scan,
            string vtStatus,
            bool vtDegraded,
            bool otxDegraded,
            string vtVerdict,
            string otxVerdict,
            OtxNormalizedData otx,
            string overallVerdict)
        {
            var parts = new List<string>();

            if (vtDegraded && !otxDegraded)
            {
                parts.Add(
                    $"VirusTotal was unavailable ({vtStatus}), so this partial assessment for {scan.Target} is based on AlienVault OTX ({otx.PulseCount} pulse(s), verdict: {otxVerdict}).");
            }
            else if (otxDegraded && !vtDegraded)
            {
                parts.Add(
                    $"AlienVault OTX was unavailable ({otx.Status}), so this partial assessment for {scan.Target} is based on VirusTotal ({scan.MaliciousDetections ?? 0} malicious / {scan.SuspiciousDetections ?? 0} suspicious detections, verdict: {vtVerdict}).");
            }
            else if (vtDegraded && otxDegraded)
            {
                parts.Add($"Both threat-intelligence sources were unavailable for {scan.Target}, making the assessment inconclusive.");
            }
            else if (vtVerdict == otxVerdict)
            {
                parts.Add(
                    $"VirusTotal and AlienVault OTX both assess {scan.Target} as {overallVerdict}. VirusTotal reports {scan.MaliciousDetections ?? 0} malicious and {scan.SuspiciousDetections ?? 0} suspicious detections, while AlienVault OTX references {otx.PulseCount} community threat pulse(s).");
            }
            else
            {
                parts.Add(
                    $"VirusTotal ({vtVerdict}) and AlienVault OTX ({otxVerdict}) show differing signals for {scan.Target}, resulting in an overall {overallVerdict} verdict. VirusTotal reports {scan.MaliciousDetections ?? 0} malicious detections compared to {otx.PulseCount} OTX threat pulse(s).");
            }

            parts.Add("Generated locally via deterministic fallback while the Cloudflare Agent was unavailable.");

            return string.Join(" ", parts);
        }

        private static SourceSummaryDto BuildSource1Summary(
            Scan scan,
            string vtStatus,
            string? vtError,
            string vtVerdict)
        {
            var signals = new List<string>();
            var metadata = new Dictionary<string, object?>();

            if (vtStatus == "ok")
            {
                var mal = scan.MaliciousDetections ?? 0;
                var susp = scan.SuspiciousDetections ?? 0;
                var harmless = scan.HarmlessDetections ?? 0;
                var undetected = scan.UndetectedDetections ?? 0;

                signals.Add($"{mal} malicious / {susp} suspicious / {harmless} harmless / {undetected} undetected detections");
                metadata["maliciousDetections"] = mal;
                metadata["suspiciousDetections"] = susp;
                metadata["harmlessDetections"] = harmless;

                if (scan.Reputation.HasValue)
                {
                    signals.Add($"Reputation score: {scan.Reputation.Value}");
                    metadata["reputation"] = scan.Reputation.Value;
                }

                if (scan.IpScan != null)
                {
                    var ipParts = new List<string>();
                    if (!string.IsNullOrWhiteSpace(scan.IpScan.AsOwner)) ipParts.Add($"AS Owner: {scan.IpScan.AsOwner}");
                    if (scan.IpScan.Asn.HasValue)
                    {
                        ipParts.Add($"AS{scan.IpScan.Asn.Value}");
                        metadata["asn"] = scan.IpScan.Asn.Value;
                    }
                    if (!string.IsNullOrWhiteSpace(scan.IpScan.Country))
                    {
                        ipParts.Add($"Country: {scan.IpScan.Country}");
                        metadata["country"] = scan.IpScan.Country;
                    }
                    if (!string.IsNullOrWhiteSpace(scan.IpScan.Network)) metadata["network"] = scan.IpScan.Network;

                    if (ipParts.Count > 0)
                        signals.Add(string.Join(" • ", ipParts));
                }

                if (scan.DomainScan != null)
                {
                    var domParts = new List<string>();
                    if (!string.IsNullOrWhiteSpace(scan.DomainScan.Registrar))
                    {
                        domParts.Add($"Registrar: {scan.DomainScan.Registrar}");
                        metadata["registrar"] = scan.DomainScan.Registrar;
                    }
                    if (!string.IsNullOrWhiteSpace(scan.DomainScan.Tld))
                    {
                        domParts.Add($"TLD: .{scan.DomainScan.Tld}");
                        metadata["tld"] = scan.DomainScan.Tld;
                    }

                    if (domParts.Count > 0)
                        signals.Add(string.Join(" • ", domParts));
                }
            }
            else
            {
                signals.Add(vtError ?? $"VirusTotal returned status '{vtStatus}'.");
            }

            return new SourceSummaryDto
            {
                Provider = "VirusTotal",
                Status = vtStatus,
                Verdict = vtVerdict,
                KeySignals = signals,
                Metadata = metadata
            };
        }

        private static SourceSummaryDto BuildSource2Summary(OtxNormalizedData otx, string otxVerdict)
        {
            var signals = new List<string>();
            var metadata = new Dictionary<string, object?>();

            if (otx.Status == "ok")
            {
                signals.Add(otx.PulseCount == 0
                    ? "0 community threat pulses referencing this indicator"
                    : $"Referenced in {otx.PulseCount} community threat pulse{(otx.PulseCount == 1 ? "" : "s")}");
                metadata["pulseCount"] = otx.PulseCount;

                if (otx.MalwareFamilies.Count > 0)
                    signals.Add($"Malware families: {string.Join(", ", otx.MalwareFamilies.Take(5))}");

                if (otx.Adversaries.Count > 0)
                    signals.Add($"Attributed adversaries: {string.Join(", ", otx.Adversaries.Take(4))}");

                if (otx.AttackIds.Count > 0)
                    signals.Add($"MITRE ATT&CK IDs: {string.Join(", ", otx.AttackIds.Take(6))}");

                if (otx.Tags.Count > 0)
                    signals.Add($"Top tags: {string.Join(", ", otx.Tags.Take(6))}");

                if (otx.ValidationFlags.Count > 0)
                {
                    var flagNames = otx.ValidationFlags
                        .Select(v => !string.IsNullOrWhiteSpace(v.Name) ? v.Name : v.Source)
                        .Where(v => !string.IsNullOrWhiteSpace(v))
                        .Take(3);
                    signals.Add($"Validation flags: {string.Join(", ", flagNames)}");
                    metadata["hasValidationFlags"] = true;
                }

                if (!string.IsNullOrWhiteSpace(otx.CountryCode)) metadata["countryCode"] = otx.CountryCode;
                if (!string.IsNullOrWhiteSpace(otx.Asn)) metadata["asn"] = otx.Asn;
                if (otx.Reputation.HasValue) metadata["reputation"] = otx.Reputation.Value;
            }
            else if (otx.Status == "not_found")
            {
                signals.Add("No AlienVault OTX record or threat pulses indexed for this target.");
                metadata["pulseCount"] = 0;
            }
            else
            {
                signals.Add(otx.ErrorMessage ?? $"AlienVault OTX returned status '{otx.Status}'.");
            }

            return new SourceSummaryDto
            {
                Provider = "AlienVault OTX",
                Status = otx.Status,
                Verdict = otxVerdict,
                KeySignals = signals,
                Metadata = metadata
            };
        }

        private static string DeriveVtVerdict(Scan scan, string vtStatus)
        {
            if (vtStatus != "ok")
                return "unknown";
            if ((scan.MaliciousDetections ?? 0) > 0)
                return "malicious";
            if ((scan.SuspiciousDetections ?? 0) > 0)
                return "suspicious";
            return "clean";
        }

        private static string DeriveOtxVerdict(OtxNormalizedData otx)
        {
            if (IsDegradedStatus(otx.Status))
                return "unknown";
            if (!string.IsNullOrWhiteSpace(otx.DerivedVerdict))
                return otx.DerivedVerdict;
            if (otx.Status == "not_found" || otx.PulseCount <= 0)
                return "clean";
            return otx.PulseCount >= 5 && !HasBenignValidation(otx) ? "malicious" : "suspicious";
        }

        private static bool HasBenignValidation(OtxNormalizedData otx) =>
            otx.ValidationFlags.Any(flag =>
            {
                var text = $"{flag.Source} {flag.Name} {flag.Message}".ToLowerInvariant();
                return text.Contains("whitelist")
                    || text.Contains("cdn")
                    || text.Contains("akamai")
                    || text.Contains("cloudflare")
                    || text.Contains("alexa")
                    || text.Contains("majestic")
                    || text.Contains("false_positive")
                    || text.Contains("known");
            });

        private static bool IsDegradedStatus(string status) =>
            status is "timeout" or "rate_limited" or "error";

        private static int? ExtractNumericAsn(string? asn)
        {
            if (string.IsNullOrWhiteSpace(asn))
                return null;
            var match = Regex.Match(asn, @"\d+");
            return match.Success && int.TryParse(match.Value, out var parsed) ? parsed : null;
        }
    }
}
