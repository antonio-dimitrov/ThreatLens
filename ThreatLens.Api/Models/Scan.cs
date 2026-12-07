/*
 * File: Models/Scan.cs
 * Purpose:
 *   Root EF Core domain entity representing a threat-intelligence scan persisted in the Scans table.
 * Responsibilities:
 *   - Stores target identity, TargetType, owning UserId, UTC timestamp, and nullable VirusTotal
 *     summary metrics (Reputation and detection counts).
 *   - Links 1:1 (shared PK ScanId, cascade delete) to DomainScan, IpScan, OtxScan, and ScanComparisonReport.
 * Inputs / Outputs & Key Dependencies:
 *   - Mapped in ThreatLensContext; owned by ApplicationUser via UserId FK.
 *   - Populated by ScanService / ComparisonService and projected via DTOs/ScanMappings.cs.
 * Failure / Fallback Behavior:
 *   - Nullable VirusTotal metric fields allow persisting partial multi-source scans when VirusTotal fails
 *     while AlienVault OTX succeeds.
 */

namespace ThreatLens.Api.Models
{
    /// <summary>
    /// Root scan entity persisted in SQL Server Scans, linking VirusTotal, OTX, and comparison report rows.
    /// </summary>
    public class Scan
    {
        public int Id { get; set; }
        public string Target { get; set; } = string.Empty;

        public TargetType TargetType { get; set; }

        public string UserId { get; set; } = string.Empty; //owner of the scan

        public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

        public int? Reputation { get; set; }

        public int? MaliciousDetections { get; set; }

        public int? SuspiciousDetections { get; set; }

        public int? HarmlessDetections { get; set; }

        public int? UndetectedDetections { get; set; }

        public DomainScan? DomainScan { get; set; }
        public IpScan? IpScan { get; set; }
        public OtxScan? OtxScan { get; set; }
        public ScanComparisonReport? ComparisonReport { get; set; }
    }
}
