/*
 * File: Controllers/AdminScansController.cs
 * Purpose:
 *   Admin-only HTTP controller exposing global scan audit visibility and comparison enrichment
 *   across all users under /api/admin/scans.
 * Responsibilities:
 *   - GET /api/admin/scans: lists all scans across all users joined with owner emails.
 *   - GET /api/admin/scans/{id}: loads any scan's saved VirusTotal, OTX, and comparison report data.
 *   - POST /api/admin/scans/{id}/compare: returns cached comparison or generates/refreshes one for any scan.
 * Inputs / Outputs & Key Dependencies:
 *   - Strictly gated by [Authorize(Roles = AppRoles.Admin)] (returns 403 Forbidden for non-admins).
 *   - Depends on ScanService, ComparisonService, and ScanMappings (AdminScanDto / AdminScanDetailDto).
 * Failure / Fallback Behavior:
 *   - Returns 404 when scan id does not exist; comparison falls back locally if Cloudflare Agent is down.
 */

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Controllers
{

    /// <summary>
    /// Admin-only endpoints for auditing and comparing threat scans across all users.
    /// </summary>
    [Authorize(Roles = AppRoles.Admin)]
    [Route("api/admin/scans")]
    [ApiController]
    public class AdminScansController : ControllerBase
    {
        private readonly ScanService _scanService;
        private readonly ComparisonService _comparisonService;

        public AdminScansController(ScanService scanService, ComparisonService comparisonService)
        {
            _scanService = scanService;
            _comparisonService = comparisonService;
        }

        /// <summary>Returns all scans across all users ordered newest first.</summary>
        [HttpGet]
        public async Task<ActionResult<List<AdminScanDto>>> GetAllScans()
        {
            var items = await _scanService.GetAllScansForAdminAsync();
            return Ok(items.Select(i => i.ToAdminDto()).ToList());
        }

        /// <summary>Returns full saved details for any scan by ID, including owner email.</summary>
        [HttpGet("{id}")]
        public async Task<ActionResult<AdminScanDetailDto>> GetScanById(int id)
        {
            var item = await _scanService.GetScanByIdForAdminAsync(id);

            if (item == null)
                return NotFound();

            return Ok(item.ToAdminDetailDto());
        }

        /// <summary>Returns or generates a multi-source comparison report for any user's scan.</summary>
        [HttpPost("{id}/compare")]
        public async Task<ActionResult<AdminScanDetailDto>> CompareScanById(
            int id,
            [FromQuery] bool refresh = false,
            CancellationToken cancellationToken = default)
        {
            var item = await _comparisonService.CompareExistingScanForAdminAsync(id, refresh, cancellationToken);

            if (item == null)
                return NotFound();

            return Ok(item.ToAdminDetailDto());
        }

    }
}
