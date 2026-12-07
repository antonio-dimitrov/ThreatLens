/*
 * File: DTOs/ScanDetailDto.cs
 * Purpose:
 *   Full HTTP response contract for a single scan combining API #1 (VirusTotal), API #2 (AlienVault OTX),
 *   and the persisted multi-source comparison report.
 * Responsibilities:
 *   - Extends ScanResponseDto with nullable Domain, Ip, Otx, and ComparisonReport sections.
 * Inputs / Outputs & Key Dependencies:
 *   - Returned by GET /api/scans/{id}, POST /api/scans, POST /api/scans/compare, and POST /api/scans/{id}/compare.
 *   - Base class for AdminScanDetailDto; populated by DTOs/ScanMappings.cs.
 * Failure / Fallback Behavior:
 *   - Otx and ComparisonReport remain null for legacy single-API scans (backward-compatible contract).
 */

namespace ThreatLens.Api.DTOs
{
    public class ScanDetailDto : ScanResponseDto
    {
        public DomainScanDto? Domain { get; set; }
        public IpScanDto? Ip { get; set; }
        public OtxScanDto? Otx { get; set; }
        public ComparisonReportDto? ComparisonReport { get; set; }
    }
}
