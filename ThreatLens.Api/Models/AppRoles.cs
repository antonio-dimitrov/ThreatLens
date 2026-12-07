/*
 * File: Models/AppRoles.cs
 * Purpose:
 *   Centralized constant definitions for ThreatLens RBAC role names to prevent magic-string typos.
 * Responsibilities:
 *   - Defines Admin, User, and Guest role constants used in [Authorize(Roles = ...)] attributes,
 *     role seeding, registration, and admin role management.
 * Inputs / Outputs & Key Dependencies:
 *   - Referenced by IdentitySeeder, AuthController, AdminScansController, AdminUsersController,
 *     and AdminUserService.
 * Failure / Fallback Behavior:
 *   - None (compile-time constants).
 */

namespace ThreatLens.Api.Models
{
    /// <summary>Canonical role name constants used for ASP.NET Core Identity authorization.</summary>
    public class AppRoles
    {
        public const string Admin = "Admin";
        public const string User = "User";
        public const string Guest = "Guest";
    }
}
