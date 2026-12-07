/*
 * File: Controllers/ProfileController.cs
 * Purpose:
 *   Authenticated self-service profile controller under /api/profile allowing users to view their
 *   profile metadata, update their avatar, or permanently delete their own account.
 * Responsibilities:
 *   - GET /api/profile: returns the authenticated user's email and profilePictureUrl.
 *   - PUT /api/profile/picture: persists an updated ProfilePictureUrl on ApplicationUser.
 *   - DELETE /api/profile: deletes the caller's Identity account (cascading their scans).
 * Inputs / Outputs & Key Dependencies:
 *   - Protected by [Authorize]; uses UserManager<ApplicationUser>, IAuthService, and UpdatePictureDto.
 * Failure / Fallback Behavior:
 *   - Returns 401 if NameIdentifier claim is missing, 404 if the user record no longer exists,
 *     and 400 with Identity error descriptions if deletion fails.
 */

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Controllers
{
    /// <summary>
    /// Exposes self-service endpoints for the authenticated user's profile and account deletion.
    /// </summary>
    [Authorize]
    [Route("api/[controller]")]
    [ApiController]
    public class ProfileController : ControllerBase
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly IAuthService _authService; 

        public ProfileController(UserManager<ApplicationUser> userManager, IAuthService authService)
        {
            _userManager = userManager;
            _authService = authService;
        }

        /// <summary>Returns the authenticated user's email and profile picture URL.</summary>
        [HttpGet]
        public async Task<IActionResult> GetProfile()
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);

         
            if (string.IsNullOrEmpty(userId)) return Unauthorized();

            var user = await _userManager.FindByIdAsync(userId);
            if (user == null) return NotFound();

            return Ok(new
            {
                email = user.Email,
                profilePictureUrl = user.ProfilePictureUrl
            });
        }

        /// <summary>Updates the authenticated user's stored profile picture URL or data URI.</summary>
        [HttpPut("picture")]
        public async Task<IActionResult> UpdateProfilePicture([FromBody] UpdatePictureDto dto)
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);

            if (string.IsNullOrEmpty(userId)) return Unauthorized();

            var user = await _userManager.FindByIdAsync(userId);
            if (user == null) return NotFound();

            user.ProfilePictureUrl = dto.PictureUrl;
            await _userManager.UpdateAsync(user);

            return Ok(new { profilePictureUrl = user.ProfilePictureUrl });
        }

        /// <summary>Permanently deletes the authenticated user's account and cascades to their scans.</summary>
        [HttpDelete]
        public async Task<IActionResult> DeleteProfile()
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);

            if (string.IsNullOrEmpty(userId))
                return Unauthorized();

            var (succeeded, errors) = await _authService.DeleteUserAsync(userId);

            if (!succeeded)
                return BadRequest(errors);

            return NoContent();
        }
    }
}