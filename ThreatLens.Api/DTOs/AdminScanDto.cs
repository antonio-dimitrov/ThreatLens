/*
 * File: DTOs/AdminScanDto.cs
 * Purpose:
 *   Admin-only scan summary DTO adding owner attribution to ScanResponseDto for global audit listings.
 * Responsibilities:
 *   - Extends ScanResponseDto with UserId and nullable UserEmail.
 * Inputs / Outputs & Key Dependencies:
 *   - Returned by GET /api/admin/scans in AdminScansController; mapped from AdminScanItem by ScanMappings.
 * Failure / Fallback Behavior:
 *   - UserEmail is nullable in case an Identity record lacks an email string.
 */

namespace ThreatLens.Api.DTOs
{
    public class AdminScanDto : ScanResponseDto
    {
        public string UserId { get; set; } = string.Empty;
        public string? UserEmail { get; set; }
    }
}
