/*
 * File: DTOs/CreateScanDto.cs
 * Purpose:
 *   HTTP request payload contract for initiating single-API and multi-source threat scans.
 * Responsibilities:
 *   - Captures and requires a non-empty Target string (domain name or IPv4/IPv6 address).
 * Inputs / Outputs & Key Dependencies:
 *   - Accepted by POST /api/scans and POST /api/scans/compare in ScansController.
 *   - Further validated by Services/TargetValidator.cs.
 * Failure / Fallback Behavior:
 *   - Missing Target triggers automatic ASP.NET Core [ApiController] HTTP 400 validation errors.
 */

using System.ComponentModel.DataAnnotations;

namespace ThreatLens.Api.DTOs
{
    public class CreateScanDto
    {
        [Required]
        public string Target { get; set; } = string.Empty;
    }
}
