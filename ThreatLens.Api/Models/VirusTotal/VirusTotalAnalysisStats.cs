/*
 * File: Models/VirusTotal/VirusTotalAnalysisStats.cs
 * Purpose:
 *   Deserialization model for VirusTotal v3 "last_analysis_stats" vendor detection counts.
 * Responsibilities:
 *   - Maps malicious, suspicious, harmless, and undetected integer tallies from VT domain and IP payloads.
 * Inputs / Outputs & Key Dependencies:
 *   - Nested inside VirusTotalDomainAttributes and VirusTotalIpAttributes; read by ScanService and ComparisonService.
 * Failure / Fallback Behavior:
 *   - Nullable ints prevent deserialization errors when VirusTotal omits individual stat buckets.
 */

using System.Text.Json.Serialization;

namespace ThreatLens.Api.Models.VirusTotal
{
    public class VirusTotalAnalysisStats
    {
        [JsonPropertyName("malicious")]
        public int? Malicious { get; set; }

        [JsonPropertyName("suspicious")]
        public int? Suspicious { get; set; }

        [JsonPropertyName("harmless")]
        public int? Harmless { get; set; }

        [JsonPropertyName("undetected")]
        public int? Undetected { get; set; }
    }
}
