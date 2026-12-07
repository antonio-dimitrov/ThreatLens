/*
 * File: Controllers/AdminUsersController.cs
 * Purpose:
 *   Admin-only HTTP controller for viewing registered users, managing roles, and deleting user accounts
 *   under /api/admin/users.
 * Responsibilities:
 *   - GET /api/admin/users: lists all users with assigned roles and profile picture URLs.
 *   - PUT /api/admin/users/{id}/role: updates a target user's role (Admin, User, Guest).
 *   - DELETE /api/admin/users/{id}: removes a target user and cascades deletion to their scans.
 * Inputs / Outputs & Key Dependencies:
 *   - Strictly gated by [Authorize(Roles = AppRoles.Admin)]; extracts caller ID from ClaimTypes.NameIdentifier.
 *   - Delegates business rules (including self-modification guards) to AdminUserService.
 * Failure / Fallback Behavior:
 *   - Returns 401 if caller NameIdentifier claim is missing; returns 400 on invalid role, missing user,
 *     or attempted self-role-change/self-deletion.
 */

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Controllers
{
    /// <summary>
    /// Admin-only endpoints for user directory listing, role assignment, and account removal.
    /// </summary>
    [Authorize(Roles = AppRoles.Admin)]
    [Route("api/admin/users")]
    [ApiController]
    public class AdminUsersController : ControllerBase
    {
        private readonly AdminUserService _adminUserService;

        public AdminUsersController(AdminUserService adminUserService)
        {
            _adminUserService = adminUserService;
        }

        /// <summary>Lists all registered users with their assigned roles.</summary>
        [HttpGet]
        public async Task<ActionResult<List<UserDto>>> GetAllUsers()
        {
            var users = await _adminUserService.GetAllUsersAsync();
            return Ok(users);
        }

        /// <summary>Replaces the target user's roles with the requested valid role (blocks self-change).</summary>
        [HttpPut("{id}/role")]
        public async Task<IActionResult> ChangeRole(string id, [FromBody] ChangeRoleDto dto)
        {
            var currentUserId = User.FindFirstValue(ClaimTypes.NameIdentifier);

            if (string.IsNullOrEmpty(currentUserId))
                return Unauthorized();

            var (succeeded, errorMessage) = await _adminUserService.ChangeUserRoleAsync(id, dto.NewRole, currentUserId);

            if (!succeeded)
                return BadRequest(errorMessage);

            return Ok(new { Message = $"User role successfully updated to {dto.NewRole}." });
        }

        /// <summary>Deletes a target user account and cascades to their scans (blocks self-deletion).</summary>
        [HttpDelete("{id}")]
        public async Task<IActionResult> DeleteUser(string id)
        {
            var currentUserId = User.FindFirstValue(ClaimTypes.NameIdentifier);

            if (string.IsNullOrEmpty(currentUserId))
                return Unauthorized();

            var (succeeded, errors) = await _adminUserService.DeleteUserAsync(id, currentUserId);

            if (!succeeded)
                return BadRequest(errors);

            return NoContent();
        }
    }
}