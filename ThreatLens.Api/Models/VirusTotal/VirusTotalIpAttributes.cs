/*
 * File: Models/VirusTotal/VirusTotalIpAttributes.cs
 * Purpose:
 *   Deserialization model for the "attributes" object in VirusTotal v3 GET /ip_addresses/{ip} responses.
 * Responsibilities:
 *   - Maps reputation, last_analysis_stats, country, as_owner, asn, and network CIDR.
 * Inputs / Outputs & Key Dependencies:
 *   - Wrapped by VirusTotalIpData; mapped onto Scan + IpScan by ScanService and ComparisonService.
 * Failure / Fallback Behavior:
 *   - All properties are nullable to tolerate incomplete ASN/geolocation metadata from VirusTotal.
 */

using System.Text.Json.Serialization;

namespace ThreatLens.Api.Models.VirusTotal
{
    public class VirusTotalIpAttributes
    {
        [JsonPropertyName("reputation")]
        public int? Reputation { get; set; }

        [JsonPropertyName("last_analysis_stats")]
        public VirusTotalAnalysisStats? LastAnalysisStats { get; set; }

        [JsonPropertyName("country")]
        public string? Country { get; set; }

        [JsonPropertyName("as_owner")]
        public string? AsOwner { get; set; }

        [JsonPropertyName("asn")]
        public int? Asn { get; set; }

        [JsonPropertyName("network")]
        public string? Network { get; set; }
    }
}
