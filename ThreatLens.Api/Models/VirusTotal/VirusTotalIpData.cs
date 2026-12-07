/*
 * File: Models/VirusTotal/VirusTotalIpData.cs
 * Purpose:
 *   Deserialization wrapper for the "data" envelope inside VirusTotal v3 IP address reports.
 * Responsibilities:
 *   - Maps id, type, and nested VirusTotalIpAttributes.
 * Inputs / Outputs & Key Dependencies:
 *   - Wrapped by VirusTotalIPResponse; deserialized by VirusTotalService.GetIpReportAsync.
 * Failure / Fallback Behavior:
 *   - Nullable Attributes allows callers (ComparisonService) to detect empty upstream payloads safely.
 */

using System.Text.Json.Serialization;

namespace ThreatLens.Api.Models.VirusTotal
{
    public class VirusTotalIpData
    {
        [JsonPropertyName("id")]
        public string? Id { get; set; }

        [JsonPropertyName("type")]
        public string? Type { get; set; }

        [JsonPropertyName("attributes")]
        public VirusTotalIpAttributes? Attributes { get; set; }
    }
}
