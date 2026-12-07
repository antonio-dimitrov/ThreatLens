/*
 * File: Services/OtxService.cs
 * Purpose:
 *   Typed external HTTP client and normalizer for Threat Intelligence API #2 (AlienVault OTX API v1).
 * Responsibilities:
 *   - Routes Domain, IPv4, and IPv6 targets to indicators/{domain|IPv4|IPv6}/{target}/general.
 *   - Extracts and normalizes top 10 pulses, adversaries, malware families, MITRE ATT&CK IDs,
 *     tags, benign/CDN whitelist validation flags, reputation, country/ASN, and deterministic DerivedVerdict.
 *   - Converts OtxNormalizedData into an OtxScan EF Core entity (with bounded RawResponseJson).
 * Inputs / Outputs & Key Dependencies:
 *   - Registered as a typed HttpClient (Timeout 10s); reads secret AlienVaultOtx:ApiKey from IConfiguration.
 *   - Uses Models/Otx/OtxGeneralResponse.cs and Models/OtxNormalizedData.cs; called by ComparisonService.
 * Failure / Fallback Behavior:
 *   - Non-throwing fault isolation: GetNormalizedReportSafeAsync catches timeouts, 429 rate limits,
 *     404 not_found, 5xx/network/JSON errors, and missing API key, returning a degraded OtxNormalizedData
 *     so multi-source comparison can continue with VirusTotal data instead of aborting.
 */

using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using ThreatLens.Api.Models;
using ThreatLens.Api.Models.Otx;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Fault-isolated HTTP client and normalizer for AlienVault OTX API v1 indicator intelligence.
    /// </summary>
    public class OtxService
    {
        private const int MaxPulses = 10;
        private const int MaxTags = 15;
        private const int MaxRawJsonLength = 200_000;

        private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

        private readonly HttpClient _httpClient;
        private readonly IConfiguration _configuration;
        private readonly ILogger<OtxService> _logger;

        public OtxService(
            HttpClient httpClient,
            IConfiguration configuration,
            ILogger<OtxService> logger)
        {
            _httpClient = httpClient;
            _configuration = configuration;
            _logger = logger;
        }

        /// <summary>
        /// Queries AlienVault OTX for a domain or IPv4/IPv6 indicator and always returns a normalized result,
        /// degrading gracefully to status not_found, rate_limited, timeout, or error on upstream issues.
        /// </summary>
        public async Task<OtxNormalizedData> GetNormalizedReportSafeAsync(
            string target,
            TargetType targetType,
            CancellationToken cancellationToken = default)
        {
            var normalizedTarget = target.Trim();
            var indicatorType = ResolveIndicatorType(normalizedTarget, targetType);
            var retrievedAt = DateTime.UtcNow;

            var apiKey = _configuration["AlienVaultOtx:ApiKey"];
            if (string.IsNullOrWhiteSpace(apiKey))
            {
                _logger.LogError("AlienVault OTX API key (AlienVaultOtx:ApiKey) is not configured.");
                return BuildDegraded(
                    normalizedTarget,
                    indicatorType,
                    "error",
                    "Second threat-intelligence provider is not configured.",
                    retrievedAt);
            }

            var path = $"indicators/{indicatorType}/{Uri.EscapeDataString(normalizedTarget)}/general";
            using var request = new HttpRequestMessage(HttpMethod.Get, path);
            request.Headers.Add("X-OTX-API-KEY", apiKey);

            HttpResponseMessage response;
            try
            {
                response = await _httpClient.SendAsync(request, cancellationToken);
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogWarning(ex, "AlienVault OTX request timed out for {Target}", normalizedTarget);
                return BuildDegraded(
                    normalizedTarget,
                    indicatorType,
                    "timeout",
                    "AlienVault OTX request timed out; comparison is partial.",
                    retrievedAt);
            }
            catch (HttpRequestException ex)
            {
                _logger.LogWarning(ex, "Could not reach AlienVault OTX for {Target}", normalizedTarget);
                return BuildDegraded(
                    normalizedTarget,
                    indicatorType,
                    "error",
                    "AlienVault OTX is currently unavailable; comparison is partial.",
                    retrievedAt);
            }

            using (response)
            {
                var rawBody = await response.Content.ReadAsStringAsync(cancellationToken);

                if (!response.IsSuccessStatusCode)
                {
                    if (response.StatusCode == HttpStatusCode.NotFound)
                    {
                        return new OtxNormalizedData
                        {
                            Status = "not_found",
                            ErrorMessage = "No AlienVault OTX record found for this target.",
                            Indicator = normalizedTarget,
                            IndicatorType = indicatorType,
                            PulseCount = 0,
                            DerivedVerdict = "clean",
                            RetrievedAtUtc = retrievedAt
                        };
                    }

                    if (response.StatusCode == HttpStatusCode.TooManyRequests)
                    {
                        response.Headers.TryGetValues("X-RateLimit-Remaining", out var remaining);
                        _logger.LogWarning(
                            "AlienVault OTX rate limit reached for {Target} (remaining: {Remaining})",
                            normalizedTarget,
                            remaining != null ? string.Join(",", remaining) : "unknown");

                        return BuildDegraded(
                            normalizedTarget,
                            indicatorType,
                            "rate_limited",
                            "AlienVault OTX rate limit reached; comparison is partial.",
                            retrievedAt);
                    }

                    _logger.LogWarning(
                        "AlienVault OTX returned {StatusCode} for {Path}",
                        (int)response.StatusCode,
                        path);

                    return BuildDegraded(
                        normalizedTarget,
                        indicatorType,
                        "error",
                        "AlienVault OTX is currently unavailable; comparison is partial.",
                        retrievedAt);
                }

                OtxGeneralResponse? parsed;
                try
                {
                    parsed = JsonSerializer.Deserialize<OtxGeneralResponse>(rawBody, JsonOptions);
                }
                catch (JsonException ex)
                {
                    _logger.LogWarning(ex, "AlienVault OTX returned unreadable JSON for {Target}", normalizedTarget);
                    return BuildDegraded(
                        normalizedTarget,
                        indicatorType,
                        "error",
                        "AlienVault OTX returned an unreadable response; comparison is partial.",
                        retrievedAt);
                }

                if (parsed == null)
                {
                    return BuildDegraded(
                        normalizedTarget,
                        indicatorType,
                        "error",
                        "AlienVault OTX returned an empty response; comparison is partial.",
                        retrievedAt);
                }

                return NormalizeResponse(parsed, normalizedTarget, indicatorType, rawBody, retrievedAt);
            }
        }

        /// <summary>Maps normalized OTX intelligence into a persistable OtxScan EF Core entity.</summary>
        public static OtxScan ToEntity(OtxNormalizedData data)
        {
            var payload = new OtxNormalizedPayload
            {
                Pulses = data.Pulses,
                Adversaries = data.Adversaries,
                MalwareFamilies = data.MalwareFamilies,
                AttackIds = data.AttackIds,
                Tags = data.Tags,
                ValidationFlags = data.ValidationFlags
            };

            return new OtxScan
            {
                Status = data.Status,
                ErrorMessage = data.ErrorMessage,
                IndicatorType = data.IndicatorType,
                PulseCount = data.PulseCount,
                Reputation = data.Reputation,
                CountryCode = data.CountryCode,
                Asn = data.Asn,
                DerivedVerdict = data.DerivedVerdict,
                NormalizedJson = JsonSerializer.Serialize(payload, JsonOptions),
                RawResponseJson = data.RawResponseJson,
                RetrievedAtUtc = data.RetrievedAtUtc
            };
        }

        private static string ResolveIndicatorType(string target, TargetType targetType)
        {
            if (targetType == TargetType.Domain)
                return "domain";

            if (IPAddress.TryParse(target, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6)
                return "IPv6";

            return "IPv4";
        }

        private static OtxNormalizedData NormalizeResponse(
            OtxGeneralResponse response,
            string fallbackTarget,
            string indicatorType,
            string rawBody,
            DateTime retrievedAt)
        {
            var rawPulses = response.PulseInfo?.Pulses ?? new List<OtxPulseItem>();
            var pulseCount = response.PulseInfo?.Count ?? rawPulses.Count;

            var topPulses = rawPulses
                .OrderByDescending(p => p.Modified ?? p.Created ?? string.Empty, StringComparer.Ordinal)
                .Take(MaxPulses)
                .Select(p => new OtxPulseSummary
                {
                    Id = p.Id ?? string.Empty,
                    Name = p.Name ?? "Unnamed Pulse",
                    Created = p.Created,
                    Modified = p.Modified,
                    Adversary = ExtractSingleText(p.Adversary),
                    MalwareFamilies = ExtractTextList(p.MalwareFamilies),
                    AttackIds = ExtractAttackIdList(p.AttackIds),
                    Tags = (p.Tags ?? new List<string>())
                        .Where(t => !string.IsNullOrWhiteSpace(t))
                        .Select(t => t.Trim())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList(),
                    TargetedCountries = (p.TargetedCountries ?? new List<string>())
                        .Where(c => !string.IsNullOrWhiteSpace(c))
                        .Select(c => c.Trim())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList()
                })
                .ToList();

            var adversaries = rawPulses
                .Select(p => ExtractSingleText(p.Adversary))
                .Where(a => !string.IsNullOrWhiteSpace(a))
                .Select(a => a!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(15)
                .ToList();

            var malwareFamilies = rawPulses
                .SelectMany(p => ExtractTextList(p.MalwareFamilies))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(15)
                .ToList();

            var attackIds = rawPulses
                .SelectMany(p => ExtractAttackIdList(p.AttackIds))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(20)
                .ToList();

            var tags = rawPulses
                .SelectMany(p => p.Tags ?? Enumerable.Empty<string>())
                .Where(t => !string.IsNullOrWhiteSpace(t))
                .Select(t => t.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(MaxTags)
                .ToList();

            var validationFlags = (response.Validation ?? new List<OtxValidationItem>())
                .Where(v => !string.IsNullOrWhiteSpace(v.Name) || !string.IsNullOrWhiteSpace(v.Message))
                .Select(v => new OtxValidationFlag
                {
                    Source = v.Source?.Trim() ?? string.Empty,
                    Name = v.Name?.Trim() ?? string.Empty,
                    Message = v.Message?.Trim() ?? string.Empty
                })
                .ToList();

            var derivedVerdict = ComputeDerivedVerdict(pulseCount, malwareFamilies, adversaries, validationFlags);

            string? boundedRawJson = rawBody.Length <= MaxRawJsonLength
                ? rawBody
                : rawBody[..MaxRawJsonLength];

            return new OtxNormalizedData
            {
                Status = "ok",
                ErrorMessage = null,
                Indicator = string.IsNullOrWhiteSpace(response.Indicator) ? fallbackTarget : response.Indicator.Trim(),
                IndicatorType = indicatorType,
                PulseCount = pulseCount,
                Reputation = response.Reputation,
                CountryCode = string.IsNullOrWhiteSpace(response.CountryCode) ? null : response.CountryCode.Trim(),
                Asn = string.IsNullOrWhiteSpace(response.Asn) ? null : response.Asn.Trim(),
                DerivedVerdict = derivedVerdict,
                Pulses = topPulses,
                Adversaries = adversaries,
                MalwareFamilies = malwareFamilies,
                AttackIds = attackIds,
                Tags = tags,
                ValidationFlags = validationFlags,
                RawResponseJson = boundedRawJson,
                RetrievedAtUtc = retrievedAt
            };
        }

        private static string ComputeDerivedVerdict(
            int pulseCount,
            List<string> malwareFamilies,
            List<string> adversaries,
            List<OtxValidationFlag> validationFlags)
        {
            if (pulseCount <= 0)
                return "clean";

            var hasBenignValidation = validationFlags.Any(IsBenignValidationFlag);

            if (!hasBenignValidation && (pulseCount >= 5 || malwareFamilies.Count > 0 || adversaries.Count > 0))
                return "malicious";

            return "suspicious";
        }

        private static bool IsBenignValidationFlag(OtxValidationFlag flag)
        {
            var combined = $"{flag.Source} {flag.Name} {flag.Message}".ToLowerInvariant();
            return combined.Contains("whitelist")
                || combined.Contains("cdn")
                || combined.Contains("akamai")
                || combined.Contains("cloudflare")
                || combined.Contains("alexa")
                || combined.Contains("majestic")
                || combined.Contains("false_positive")
                || combined.Contains("known");
        }

        private static OtxNormalizedData BuildDegraded(
            string indicator,
            string indicatorType,
            string status,
            string errorMessage,
            DateTime retrievedAt) => new()
            {
                Status = status,
                ErrorMessage = errorMessage,
                Indicator = indicator,
                IndicatorType = indicatorType,
                PulseCount = 0,
                DerivedVerdict = "unknown",
                RetrievedAtUtc = retrievedAt
            };

        private static string? ExtractSingleText(JsonElement? element)
        {
            if (!element.HasValue)
                return null;

            var el = element.Value;
            if (el.ValueKind == JsonValueKind.String)
            {
                var str = el.GetString()?.Trim();
                return string.IsNullOrWhiteSpace(str) ? null : str;
            }

            if (el.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in el.EnumerateArray())
                {
                    var text = ExtractSingleText(item);
                    if (!string.IsNullOrWhiteSpace(text))
                        return text;
                }
            }

            if (el.ValueKind == JsonValueKind.Object)
            {
                if (el.TryGetProperty("display_name", out var dn) && dn.ValueKind == JsonValueKind.String)
                    return dn.GetString()?.Trim();
                if (el.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String)
                    return n.GetString()?.Trim();
            }

            return null;
        }

        private static List<string> ExtractTextList(List<JsonElement>? elements)
        {
            var result = new List<string>();
            if (elements == null)
                return result;

            foreach (var el in elements)
            {
                string? value = el.ValueKind switch
                {
                    JsonValueKind.String => el.GetString()?.Trim(),
                    JsonValueKind.Object when el.TryGetProperty("display_name", out var dn) && dn.ValueKind == JsonValueKind.String => dn.GetString()?.Trim(),
                    JsonValueKind.Object when el.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String => n.GetString()?.Trim(),
                    JsonValueKind.Object when el.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String => id.GetString()?.Trim(),
                    _ => null
                };

                if (!string.IsNullOrWhiteSpace(value))
                    result.Add(value);
            }

            return result.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static List<string> ExtractAttackIdList(List<JsonElement>? elements)
        {
            var result = new List<string>();
            if (elements == null)
                return result;

            foreach (var el in elements)
            {
                string? value = el.ValueKind switch
                {
                    JsonValueKind.String => el.GetString()?.Trim(),
                    JsonValueKind.Object when el.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String => id.GetString()?.Trim(),
                    JsonValueKind.Object when el.TryGetProperty("display_name", out var dn) && dn.ValueKind == JsonValueKind.String => dn.GetString()?.Trim(),
                    _ => null
                };

                if (!string.IsNullOrWhiteSpace(value))
                    result.Add(value);
            }

            return result.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
    }
}
