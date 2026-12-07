/*
 * File: Services/AdminUserService.cs
 * Purpose:
 *   Admin-only user management service handling directory listings, role changes, and user deletion.
 * Responsibilities:
 *   - Lists all ApplicationUser accounts with their assigned Identity roles mapped to UserDto.
 *   - Validates and replaces a user's roles with Admin, User, or Guest while blocking self-role changes.
 *   - Deletes user accounts (cascading their scans in SQL Server) while blocking self-deletion.
 * Inputs / Outputs & Key Dependencies:
 *   - Depends on UserManager<ApplicationUser>, AppRoles, and UserDto.
 *   - Invoked exclusively by [Authorize(Roles = AppRoles.Admin)] AdminUsersController.
 * Failure / Fallback Behavior:
 *   - Returns structured (Succeeded = false, ErrorMessage/Errors) tuples on missing users, invalid roles,
 *     or attempted self-modification so the controller returns HTTP 400 cleanly.
 */

using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Provides admin operations for listing users, changing roles, and deleting accounts with self-protection guards.
    /// </summary>
    public class AdminUserService
    {
        private readonly UserManager<ApplicationUser> _userManager;

        public AdminUserService(UserManager<ApplicationUser> userManager)
        {
            _userManager = userManager;
        }

        /// <summary>Returns all registered users with their assigned roles and profile pictures.</summary>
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

        /// <summary>Replaces a target user's roles with a valid AppRoles value; blocks admins from editing their own role.</summary>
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

        /// <summary>Deletes a target user by ID; blocks admins from deleting their own account.</summary>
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