/*
 * File: DTOs/JwtLoginRequestDto.cs
 * Purpose:
 *   HTTP request payload contract for credential-based JWT authentication via /api/auth/jwt-login.
 * Responsibilities:
 *   - Carries Email and Password submitted to AuthController.JwtLogin.
 * Inputs / Outputs & Key Dependencies:
 *   - Consumed by AuthController and forwarded to IAuthService.LoginAsync.
 * Failure / Fallback Behavior:
 *   - Empty or invalid credentials are rejected with HTTP 401 Unauthorized by AuthController.
 */

namespace ThreatLens.Api.DTOs
{
    public class JwtLoginRequestDto
    {
        public string Email { get; set; } = string.Empty;

        public string Password { get; set; } = string.Empty;
    }
}
