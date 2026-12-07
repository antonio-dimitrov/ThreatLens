/*
 * File: Models/IpScan.cs
 * Purpose:
 *   1:1 EF Core extension entity storing VirusTotal IP geolocation and ASN metadata in IpScans.
 * Responsibilities:
 *   - Holds Country, AsOwner, Asn, and Network CIDR keyed by shared primary/foreign key ScanId.
 * Inputs / Outputs & Key Dependencies:
 *   - Linked 1:1 with Models/Scan.cs in ThreatLensContext (DeleteBehavior.Cascade).
 *   - Mapped to DTOs/IpScanDto.cs by ScanMappings and cross-checked against OTX geo/ASN in comparisons.
 * Failure / Fallback Behavior:
 *   - Nullable properties tolerate missing geolocation/ASN fields; row is omitted if VT fails or target is a domain.
 */

namespace ThreatLens.Api.Models
{
    /// <summary>
    /// IP geolocation and ASN metadata linked 1:1 with a Scan in the IpScans table.
    /// </summary>
    public class IpScan
    {
        public int ScanId { get; set; }
        public Scan Scan { get; set; } = null!;

        public string? Country { get; set; }
        public string? AsOwner { get; set; }
        public int? Asn { get; set; }
        public string? Network { get; set; }
    }
}
