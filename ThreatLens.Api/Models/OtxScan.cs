/*
 * File: Models/OtxScan.cs
 * Purpose:
 *   1:1 EF Core entity persisting normalized and raw AlienVault OTX (API #2) data in OtxScans.
 * Responsibilities:
 *   - Stores queryable scalar fields (Status, IndicatorType, PulseCount, Reputation, CountryCode, Asn,
 *     DerivedVerdict, RetrievedAtUtc) alongside structured NormalizedJson and bounded RawResponseJson.
 *   - Enables loading past scan history from SQL Server without re-querying AlienVault OTX.
 * Inputs / Outputs & Key Dependencies:
 *   - Linked 1:1 with Models/Scan.cs via shared PK ScanId (DeleteBehavior.Cascade) in ThreatLensContext.
 *   - Created/updated by OtxService.ToEntity and ComparisonService; projected to DTOs/OtxScanDto.cs.
 * Failure / Fallback Behavior:
 *   - Persists degraded Status (timeout, rate_limited, error, not_found) and ErrorMessage when OTX fails,
 *     recording why a comparison was partial.
 */

namespace ThreatLens.Api.Models
{
    /// <summary>
    /// Persisted AlienVault OTX enrichment record linked 1:1 with a Scan in the OtxScans table.
    /// </summary>
    public class OtxScan
    {
        public int ScanId { get; set; }
        public Scan Scan { get; set; } = null!;

        public string Status { get; set; } = string.Empty;
        public string? ErrorMessage { get; set; }
        public string IndicatorType { get; set; } = string.Empty;
        public int PulseCount { get; set; }
        public int? Reputation { get; set; }
        public string? CountryCode { get; set; }
        public string? Asn { get; set; }
        public string DerivedVerdict { get; set; } = string.Empty;

        public string? NormalizedJson { get; set; }
        public string? RawResponseJson { get; set; }
        public DateTime RetrievedAtUtc { get; set; } = DateTime.UtcNow;
    }
}
