/*
 * File: Models/ApplicationUser.cs
 * Purpose:
 *   Custom ASP.NET Core Identity user entity extending IdentityUser with ThreatLens profile fields.
 * Responsibilities:
 *   - Adds nullable ProfilePictureUrl stored in the AspNetUsers table.
 * Inputs / Outputs & Key Dependencies:
 *   - Managed by ThreatLensContext (IdentityDbContext<ApplicationUser>), UserManager<ApplicationUser>,
 *     AuthController, ProfileController, AdminUserService, and IdentitySeeder.
 * Failure / Fallback Behavior:
 *   - Deleting an ApplicationUser cascades deletion to all owned Scan rows in SQL Server.
 */

using Microsoft.AspNetCore.Identity;

namespace ThreatLens.Api.Models
{
    /// <summary>
    /// ASP.NET Core Identity user model with optional profile picture support.
    /// </summary>
    public class ApplicationUser : IdentityUser
    {
        public string? ProfilePictureUrl { get; set; }
    }
}