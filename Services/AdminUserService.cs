using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;

namespace ThreatLens.Api.Services
{
    public class AdminUserService
    {
        private readonly UserManager<ApplicationUser> _userManager;

        public AdminUserService(UserManager<ApplicationUser> userManager)
        {
            _userManager = userManager;
        }

        public async Task<List<UserDto>> GetAllUsersAsync()
        {
          
            var users = await _userManager.Users.ToListAsync();
            var userDtos = new List<UserDto>();

           
            foreach (var user in users)
            {
               
                var roles = await _userManager.GetRolesAsync(user);

                userDtos.Add(new UserDto
                {
                    Id = user.Id,
                    Email = user.Email ?? string.Empty,
                    Roles = roles,
                    ProfilePictureUrl = user.ProfilePictureUrl
                });
            }

            return userDtos;
        }

        public async Task<(bool Succeeded, string ErrorMessage)> ChangeUserRoleAsync(string userId, string newRole, string currentAdminId)
        {
            var user = await _userManager.FindByIdAsync(userId);
            if (user == null)
                return (false, "User not found.");
   
            if (user.Id == currentAdminId)
                return (false, "You cannot change your own role from here.");
    
            var validRoles = new[] { AppRoles.Admin, AppRoles.User, AppRoles.Guest };
            if (!validRoles.Contains(newRole))
                return (false, $"Invalid role. Allowed roles are: {string.Join(", ", validRoles)}");

            var currentRoles = await _userManager.GetRolesAsync(user);
            
            var removeResult = await _userManager.RemoveFromRolesAsync(user, currentRoles);
            if (!removeResult.Succeeded)
                return (false, "Failed to remove existing roles.");

            
            var addResult = await _userManager.AddToRoleAsync(user, newRole);
            if (!addResult.Succeeded)
                return (false, "Failed to assign new role.");

            return (true, string.Empty);
        }

        public async Task<(bool Succeeded, IEnumerable<string> Errors)> DeleteUserAsync(string id, string currentAdminId)
        {
            var user = await _userManager.FindByIdAsync(id);
            if (user == null)
                return (false, new[] { "User not found." });

            if (user.Id == currentAdminId)
                return (false, new[] { "You cannot delete your own admin account from here." });

            var result = await _userManager.DeleteAsync(user);

            return (result.Succeeded, result.Errors.Select(e => e.Description));
        }
    }
}