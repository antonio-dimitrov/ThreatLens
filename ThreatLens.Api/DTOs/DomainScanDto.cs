/*
 * File: DTOs/DomainScanDto.cs
 * Purpose:
 *   HTTP response sub-DTO carrying VirusTotal domain WHOIS metadata inside ScanDetailDto.
 * Responsibilities:
 *   - Exposes Registrar, Tld, and CreationDateUtc for domain-type scans.
 * Inputs / Outputs & Key Dependencies:
 *   - Nested on DTOs/ScanDetailDto.cs; mapped from Models/DomainScan.cs by ScanMappings.
 * Failure / Fallback Behavior:
 *   - Nullable fields allow partial WHOIS data without breaking serialization.
 */

namespace ThreatLens.Api.DTOs
{
    public class DomainScanDto
    {
        public string? Registrar { get; set; }
        public string? Tld { get; set; }
        public DateTime? CreationDateUtc { get; set; }
    }
}
