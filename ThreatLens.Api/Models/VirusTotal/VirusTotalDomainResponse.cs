/*
 * File: Models/VirusTotal/VirusTotalDomainResponse.cs
 * Purpose:
 *   Root JSON deserialization contract for VirusTotal API v3 GET /domains/{domain} responses.
 * Responsibilities:
 *   - Exposes the top-level "data" property containing VirusTotalDomainData.
 * Inputs / Outputs & Key Dependencies:
 *   - Returned by VirusTotalService.GetDomainReportAsync; consumed by ScanService and ComparisonService.
 * Failure / Fallback Behavior:
 *   - Null root responses are caught by VirusTotalService and converted into a 502 VirusTotalException.
 */

using System.Text.Json.Serialization;

namespace ThreatLens.Api.Models.VirusTotal
{
    public class VirusTotalDomainResponse
    {
        [JsonPropertyName("data")]
        public VirusTotalDomainData? Data { get; set; }
    }
}
