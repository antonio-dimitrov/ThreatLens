/*
 * File: DTOs/ScanResponseDto.cs
 * Purpose:
 *   Base HTTP response contract representing a lightweight scan summary returned in list views
 *   and inherited by detail/admin DTOs.
 * Responsibilities:
 *   - Exposes Id, Target, TargetType (string), CreatedAt, Reputation, and VirusTotal detection counts.
 * Inputs / Outputs & Key Dependencies:
 *   - Returned by GET /api/scans; base class for ScanDetailDto and AdminScanDto.
 *   - Populated by DTOs/ScanMappings.cs.
 * Failure / Fallback Behavior:
 *   - Nullable VirusTotal metric fields represent scans where VirusTotal data was unavailable.
 */

namespace ThreatLens.Api.DTOs
{
    public class ScanResponseDto
    {
        public int Id { get; set; }
        public string Target { get; set; } = string.Empty;
        public string TargetType { get; set; } = string.Empty;
        public DateTime CreatedAt { get; set; } 

        public int? Reputation { get; set; }
        public int? MaliciousDetections { get; set; }
        public int? SuspiciousDetections { get; set; }
        public int? HarmlessDetections { get; set; }
        public int? UndetectedDetections { get; set; }
    }
}
