using Microsoft.AspNetCore.Identity;
using ThreatLens.Api.Models;

namespace ThreatLens.Api.Infrastructure
{
    public static class IdentitySeeder
    {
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