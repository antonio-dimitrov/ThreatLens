/*
 * File: DTOs/AdminScanDetailDto.cs
 * Purpose:
 *   Admin-only full scan detail DTO combining ScanDetailDto (Domain, IP, OTX, ComparisonReport)
 *   with owner attribution (UserId and UserEmail).
 * Responsibilities:
 *   - Carries complete single-scan audit data returned to administrators.
 * Inputs / Outputs & Key Dependencies:
 *   - Returned by GET /api/admin/scans/{id} and POST /api/admin/scans/{id}/compare in AdminScansController.
 *   - Mapped from AdminScanItem via DTOs/ScanMappings.cs.
 * Failure / Fallback Behavior:
 *   - Inherits nullable Otx and ComparisonReport fields for backward compatibility with older scans.
 */

namespace ThreatLens.Api.DTOs
{
    public class AdminScanDetailDto : ScanDetailDto
    {
        public string UserId { get; set; } = string.Empty;
        public string? UserEmail { get; set; }

    }
}
