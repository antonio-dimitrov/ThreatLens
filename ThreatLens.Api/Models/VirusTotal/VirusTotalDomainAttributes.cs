/*
 * File: Models/VirusTotal/VirusTotalDomainAttributes.cs
 * Purpose:
 *   Deserialization model for the "attributes" object in VirusTotal v3 GET /domains/{domain} responses.
 * Responsibilities:
 *   - Maps reputation, last_analysis_stats, registrar, tld, and Unix creation_date seconds.
 * Inputs / Outputs & Key Dependencies:
 *   - Wrapped by VirusTotalDomainData; mapped onto Scan + DomainScan by ScanService and ComparisonService.
 * Failure / Fallback Behavior:
 *   - All fields are nullable to tolerate partial WHOIS or analysis metadata from VirusTotal.
 */

using System.Text.Json.Serialization;

namespace ThreatLens.Api.Models.VirusTotal
{
    public class VirusTotalDomainAttributes
    {
        [JsonPropertyName("reputation")]
        public int? Reputation { get; set; }

        [JsonPropertyName("last_analysis_stats")]
        public VirusTotalAnalysisStats? LastAnalysisStats { get; set; }

       
        [JsonPropertyName("registrar")]
        public string? Registrar { get; set; }

        [JsonPropertyName("tld")]
        public string? Tld { get; set; }

       
        [JsonPropertyName("creation_date")]
        public long? CreationDate { get; set; }
    }
}
