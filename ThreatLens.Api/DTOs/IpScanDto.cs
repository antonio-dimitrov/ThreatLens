/*
 * File: DTOs/IpScanDto.cs
 * Purpose:
 *   HTTP response sub-DTO carrying VirusTotal IP geolocation and ASN metadata inside ScanDetailDto.
 * Responsibilities:
 *   - Exposes Country, AsOwner, Asn, and Network CIDR for IP-type scans.
 * Inputs / Outputs & Key Dependencies:
 *   - Nested on DTOs/ScanDetailDto.cs; mapped from Models/IpScan.cs by ScanMappings.
 * Failure / Fallback Behavior:
 *   - Nullable fields tolerate incomplete ASN/country metadata from VirusTotal.
 */

namespace ThreatLens.Api.DTOs
{
    public class IpScanDto
    {
        public string? Country { get; set; }
        public string? AsOwner { get; set; }
        public int? Asn { get; set; }
        public string? Network { get; set; }
    }
}
