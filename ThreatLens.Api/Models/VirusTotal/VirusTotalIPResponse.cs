/*
 * File: Models/VirusTotal/VirusTotalIPResponse.cs
 * Purpose:
 *   Root JSON deserialization contract for VirusTotal API v3 GET /ip_addresses/{ip} responses.
 * Responsibilities:
 *   - Exposes the top-level "data" property containing VirusTotalIpData.
 * Inputs / Outputs & Key Dependencies:
 *   - Returned by VirusTotalService.GetIpReportAsync; consumed by ScanService and ComparisonService.
 * Failure / Fallback Behavior:
 *   - Null root responses are caught by VirusTotalService and converted into a 502 VirusTotalException.
 */

using System.Text.Json.Serialization;

namespace ThreatLens.Api.Models.VirusTotal
{
    public class VirusTotalIPResponse
    {
        [JsonPropertyName("data")]
        public VirusTotalIpData? Data { get; set; }
    }
}
