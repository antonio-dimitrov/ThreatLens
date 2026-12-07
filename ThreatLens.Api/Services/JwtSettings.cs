/*
 * File: Services/JwtSettings.cs
 * Purpose:
 *   Strongly-typed options model for the "Jwt" configuration section used for token signing and validation.
 * Responsibilities:
 *   - Enforces startup DataAnnotation constraints: SecretKey (>= 32 chars for HMAC-SHA256),
 *     required Issuer and Audience, and ExpiryMinutes (1-1440, default 30).
 * Inputs / Outputs & Key Dependencies:
 *   - Bound and validated via ValidateOnStart() in Infrastructure/JwtAuthenticationExtensions.cs.
 *   - Injected via IOptions<JwtSettings> into Services/AuthService.cs.
 * Failure / Fallback Behavior:
 *   - Prevents application startup if Jwt:SecretKey is missing or shorter than 32 characters.
 */

using System.ComponentModel.DataAnnotations;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Validated configuration options for JWT signing and Bearer token validation.
    /// </summary>
    public class JwtSettings
    {
        public const string SectionName = "Jwt";

        [Required, MinLength(32)] // HmacSha256 needs a key of at least 256 bits
        public string SecretKey { get; set; } = string.Empty;

        [Required]
        public string Issuer { get; set; } = string.Empty;

        [Required]
        public string Audience { get; set; } = string.Empty;

        [Range(1, 1440)]
        public int ExpiryMinutes { get; set; } = 30;
    }
}
