/*
 * File: Models/VirusTotal/VirusTotalDomainData.cs
 * Purpose:
 *   Deserialization wrapper for the "data" envelope inside VirusTotal v3 domain reports.
 * Responsibilities:
 *   - Maps id, type, and nested VirusTotalDomainAttributes.
 * Inputs / Outputs & Key Dependencies:
 *   - Wrapped by VirusTotalDomainResponse; deserialized by VirusTotalService.GetDomainReportAsync.
 * Failure / Fallback Behavior:
 *   - Nullable Attributes allows callers (ComparisonService) to detect empty upstream payloads safely.
 */

using System.Text.Json.Serialization;

namespace ThreatLens.Api.Models.VirusTotal
{
    public class VirusTotalDomainData
    {
        [JsonPropertyName("id")]
        public string? Id { get; set; }

        [JsonPropertyName("type")]
        public string? Type { get; set; }

        [JsonPropertyName("attributes")]
        public VirusTotalDomainAttributes? Attributes { get; set; }
    }
}
