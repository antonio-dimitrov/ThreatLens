/*
 * File: DTOs/UserDto.cs
 * Purpose:
 *   Admin-only HTTP response DTO representing a safe public projection of an ApplicationUser without
 *   sensitive Identity fields (password hashes, security stamps, tokens).
 * Responsibilities:
 *   - Exposes Id, Email, Roles, and optional ProfilePictureUrl.
 * Inputs / Outputs & Key Dependencies:
 *   - Returned by GET /api/admin/users in AdminUsersController; built by AdminUserService.GetAllUsersAsync.
 * Failure / Fallback Behavior:
 *   - Defaults Roles to an empty list to avoid null reference issues in consumers.
 */

namespace ThreatLens.Api.DTOs
{
    public class UserDto
    {
        public string Id { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public IList<string> Roles { get; set; } = new List<string>();
        public string? ProfilePictureUrl { get; set; }
    }
}