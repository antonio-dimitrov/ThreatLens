/*
 * File: Infrastructure/IdentitySeeder.cs
 * Purpose:
 *   Startup database seeder ensuring core ASP.NET Core Identity roles and an initial local
 *   administrator account exist before the API begins serving requests.
 * Responsibilities:
 *   - Creates the Admin, User, and Guest roles if missing.
 *   - Creates the default local dev admin account and assigns the Admin role if not already present.
 * Inputs / Outputs & Key Dependencies:
 *   - Resolves RoleManager<IdentityRole> and UserManager<ApplicationUser> from a scoped IServiceProvider.
 *   - Invoked once at startup in Program.cs; depends on AppRoles and ApplicationUser.
 * Failure / Fallback Behavior:
 *   - Idempotent: skips role/user creation if records already exist in AspNetRoles / AspNetUsers.
 */

using Microsoft.AspNetCore.Identity;
using ThreatLens.Api.Models;

namespace ThreatLens.Api.Infrastructure
{
    /// <summary>
    /// Seeds core application roles and the initial local administrator account on startup.
    /// </summary>
    public static class IdentitySeeder
    {
        /// <summary>
        /// Ensures Admin, User, and Guest roles and the bootstrap admin account exist in Identity storage.
        /// </summary>
        public static async Task SeedAdminAsync(IServiceProvider serviceProvider)
        {
            using var scope = serviceProvider.CreateScope();
            var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();

            // 1. Създаваме всички роли
            var roles = new[] { AppRoles.Admin, AppRoles.User, AppRoles.Guest };
            foreach (var role in roles)
            {
                if (!await roleManager.RoleExistsAsync(role))
                {
                    await roleManager.CreateAsync(new IdentityRole(role));
                }
            }

            // 2. Създаваме първия админ (както го имаш досега)
            var adminEmail = "admin@threatlens.com";
            if (await userManager.FindByEmailAsync(adminEmail) == null)
            {
                var adminUser = new ApplicationUser { UserName = adminEmail, Email = adminEmail };
                await userManager.CreateAsync(adminUser, "AdminPass123!");
                await userManager.AddToRoleAsync(adminUser, AppRoles.Admin);
            }
        }
    }
}