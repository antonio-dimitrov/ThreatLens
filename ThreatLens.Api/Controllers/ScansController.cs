/*
 * File: Controllers/ScansController.cs
 * Purpose:
 *   Authenticated user-scoped HTTP controller for creating, reading, comparing, and deleting
 *   threat-intelligence scans under /api/scans.
 * Responsibilities:
 *   - GET /api/scans & GET /api/scans/{id}: lists or inspects caller-owned scans (including saved
 *     VirusTotal, AlienVault OTX, and comparison report data directly from SQL Server).
 *   - POST /api/scans: preserves single-API VirusTotal scan creation.
 *   - POST /api/scans/compare: orchestrates parallel VirusTotal + AlienVault OTX + Cloudflare Agent
 *     (or local fallback) and persists all results atomically.
 *   - POST /api/scans/{id}/compare: enriches/compares an existing owned scan (cached unless refresh=true).
 *   - DELETE /api/scans/{id}: deletes a caller-owned scan (cascades child tables).
 * Inputs / Outputs & Key Dependencies:
 *   - Authenticated via [Authorize]; scopes all queries to ClaimTypes.NameIdentifier.
 *   - Depends on ScanService, ComparisonService, ScanMappings, and CreateScanDto.
 * Failure / Fallback Behavior:
 *   - Returns 400 on invalid target format, 404 when scan does not exist or belongs to another user.
 *   - Upstream failures flow through GlobalExceptionHandler (ProblemDetails); multi-source compare
 *     degrades gracefully to partial or local-fallback reports unless both external APIs fail.
 */

using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Controllers
{
    /// <summary>
    /// Exposes user-scoped endpoints for threat-intelligence scans and multi-source comparison reports.
    /// </summary>
    [Authorize]
    [Route("api/[controller]")]
    [ApiController]
    public class ScansController : ControllerBase
    {
        private readonly ILogger<ScansController> _logger;
        private readonly ScanService _scanService;
        private readonly ComparisonService _comparisonService;

        public ScansController(
            ScanService scanService,
            ComparisonService comparisonService,
            ILogger<ScansController> logger)
        {
            _scanService = scanService;
            _comparisonService = comparisonService;
            _logger = logger;
        }

        private string UserId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

        /// <summary>Lists all scans owned by the authenticated user, newest first.</summary>
        [HttpGet]
        public async Task<ActionResult<List<ScanResponseDto>>> GetScans()
        {
            var scans = await _scanService.GetAllScansAsync(UserId);
            return Ok(scans.Select(s => s.ToDto()).ToList());     
        }

        /// <summary>Returns full details (including saved OTX and comparison report) for an owned scan from SQL Server.</summary>
        [HttpGet("{id}")]
        public async Task<ActionResult<ScanDetailDto>> GetScanById(int id)
        {
            var scan = await _scanService.GetScanByIdAsync(id, UserId);

            if (scan == null)
                return NotFound();

            return Ok(scan.ToDetailDto());
        }

        /// <summary>Runs a single-API VirusTotal scan and persists the result.</summary>
        [HttpPost]
        public async Task<ActionResult<ScanDetailDto>> AddScan(CreateScanDto request)
        {
            var scan = await _scanService.CreateScanAsync(request.Target, UserId);

            if (scan == null)
                return BadRequest("Invalid IP address or domain.");

            _logger.LogInformation("User {UserId} created scan {ScanId}", UserId, scan.Id);

            return Ok(scan.ToDetailDto());
        }

        /// <summary>Runs VirusTotal and AlienVault OTX in parallel, generates a comparison report, and persists all data.</summary>
        [HttpPost("compare")]
        public async Task<ActionResult<ScanDetailDto>> AddComparedScan(
            CreateScanDto request,
            CancellationToken cancellationToken = default)
        {
            var scan = await _comparisonService.CreateComparedScanAsync(
                request.Target,
                UserId,
                cancellationToken);

            if (scan == null)
                return BadRequest("Invalid IP address or domain.");

            return Ok(scan.ToDetailDto());
        }

        /// <summary>Returns the saved comparison report for an owned scan, or generates/refreshes it without re-calling VirusTotal.</summary>
        [HttpPost("{id}/compare")]
        public async Task<ActionResult<ScanDetailDto>> CompareExistingScan(
            int id,
            [FromQuery] bool refresh = false,
            CancellationToken cancellationToken = default)
        {
            var scan = await _comparisonService.CompareExistingScanAsync(
                id,
                UserId,
                refresh,
                cancellationToken);

            if (scan == null)
                return NotFound();

            return Ok(scan.ToDetailDto());
        }

        /// <summary>Deletes a caller-owned scan and cascades deletion to child scan and report tables.</summary>
        [HttpDelete("{id}")]
        public async Task<IActionResult> DeleteScan(int id)
        {
            var deleted = await _scanService.DeleteScanAsync(id, UserId);

            if (!deleted)
                return NotFound();

            return NoContent();
        }
    }
}
