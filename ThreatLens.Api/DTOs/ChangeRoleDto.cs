/*
 * File: DTOs/ChangeRoleDto.cs
 * Purpose:
 *   HTTP request payload contract for admin role reassignment via PUT /api/admin/users/{id}/role.
 * Responsibilities:
 *   - Carries the requested NewRole name (Admin, User, or Guest).
 * Inputs / Outputs & Key Dependencies:
 *   - Accepted by AdminUsersController.ChangeRole and validated against AppRoles in AdminUserService.
 * Failure / Fallback Behavior:
 *   - Unknown role strings are rejected with HTTP 400 BadRequest by AdminUserService.
 */

namespace ThreatLens.Api.DTOs
{
    public class ChangeRoleDto
    {
        public string NewRole { get; set; } = string.Empty;
    }
}