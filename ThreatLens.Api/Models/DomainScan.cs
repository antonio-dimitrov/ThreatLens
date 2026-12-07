/*
 * File: Models/DomainScan.cs
 * Purpose:
 *   1:1 EF Core extension entity storing VirusTotal domain WHOIS/registration metadata in DomainScans.
 * Responsibilities:
 *   - Holds Registrar, Tld, and CreationDateUtc keyed by shared primary/foreign key ScanId.
 * Inputs / Outputs & Key Dependencies:
 *   - Linked 1:1 with Models/Scan.cs in ThreatLensContext (DeleteBehavior.Cascade).
 *   - Mapped to DTOs/DomainScanDto.cs by ScanMappings.
 * Failure / Fallback Behavior:
 *   - Nullable properties tolerate incomplete WHOIS records from VirusTotal; row is omitted if VT fails or target is an IP.
 */

namespace ThreatLens.Api.Models
{
    /// <summary>
    /// Domain-specific WHOIS metadata linked 1:1 with a Scan in the DomainScans table.
    /// </summary>
    public class DomainScan
    {
        public int ScanId { get; set; }
        public Scan Scan { get; set; } = null!;

        public string? Registrar { get; set; }
        public string? Tld { get; set; }
        public DateTime? CreationDateUtc { get; set; }
    }
}
