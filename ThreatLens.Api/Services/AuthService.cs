/*
 * File: Services/AuthService.cs
 * Purpose:
 *   ASP.NET Core Identity authentication and JWT signing service backing login and account deletion.
 * Responsibilities:
 *   - Validates user credentials, enforces Identity lockout tracking (AccessFailedAsync /
 *     ResetAccessFailedCountAsync), loads user roles, and mints HMAC-SHA256 JWTs.
 *   - Supports user registration and self-service account deletion via UserManager<ApplicationUser>.
 * Inputs / Outputs & Key Dependencies:
 *   - Implements IAuthService; depends on UserManager<ApplicationUser>, IOptions<JwtSettings>, and ILogger.
 *   - Consumed by AuthController and ProfileController.
 * Failure / Fallback Behavior:
 *   - Returns null on missing user, locked-out account, or wrong password (AuthController maps to 401).
 *   - Returns (false, errors) if account creation or deletion fails in Identity.
 */

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using ThreatLens.Api.Models;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Handles credential verification, account lockout checks, JWT token generation, and user deletion.
    /// </summary>
    public class AuthService : IAuthService
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly JwtSettings _jwt;

        private readonly ILogger<AuthService> _logger;

        public AuthService(
            UserManager<ApplicationUser> userManager,
            IOptions<JwtSettings> jwtOptions,
            ILogger<AuthService> logger)
        {
            _userManager = userManager;
            _jwt = jwtOptions.Value;
            _logger = logger;
        }

        public async Task<(bool Succeeded, IEnumerable<string> Errors)> RegisterAsync(
                          string email, string password)
        {
            var user = new ApplicationUser { UserName = email, Email = email };
            var result = await _userManager.CreateAsync(user, password);

            return (result.Succeeded, result.Errors.Select(e => e.Description));
        }

        /// <summary>Verifies email/password with Identity lockout tracking and returns a signed JWT or null.</summary>
        public async Task<string?> LoginAsync(string email, string password)
        {
            var user = await _userManager.FindByEmailAsync(email);

            if (user == null)
                return null;

            if (await _userManager.IsLockedOutAsync(user))
            {
                _logger.LogWarning("Login blocked, account locked out: {UserId}", user.Id);
                return null;
            }

            if (!await _userManager.CheckPasswordAsync(user, password))
            {
                await _userManager.AccessFailedAsync(user);   
                return null;
            }

            await _userManager.ResetAccessFailedCountAsync(user);

            var roles = await _userManager.GetRolesAsync(user);

            return GenerateToken(user, roles);
        }

        /// <summary>Deletes an ApplicationUser by ID (cascading their Scans in SQL Server).</summary>
        public async Task<(bool Succeeded, IEnumerable<string> Errors)> DeleteUserAsync(string userId)
        {
            var user = await _userManager.FindByIdAsync(userId);
            if (user == null)
                return (false, new[] { "User not found." });

            var result = await _userManager.DeleteAsync(user);
            return (result.Succeeded, result.Errors.Select(e => e.Description));
        }


        private string GenerateToken(ApplicationUser user, IEnumerable<string> roles)
        {
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id),
                new Claim(ClaimTypes.Email, user.Email ?? string.Empty),
                new Claim(JwtRegisteredClaimNames.Sub, user.Email ?? string.Empty),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
            };

            foreach (var role in roles)
                claims.Add(new Claim(ClaimTypes.Role, role));

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwt.SecretKey));
            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var token = new JwtSecurityToken(
                issuer: _jwt.Issuer,
                audience: _jwt.Audience,
                claims: claims,
                expires: DateTime.UtcNow.AddMinutes(_jwt.ExpiryMinutes),
                signingCredentials: credentials);

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}
