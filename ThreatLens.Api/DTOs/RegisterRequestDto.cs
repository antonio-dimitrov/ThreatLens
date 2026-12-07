/*
 * File: DTOs/RegisterRequestDto.cs
 * Purpose:
 *   HTTP request payload contract for creating a new ThreatLens account via /api/auth/register.
 * Responsibilities:
 *   - Enforces required, email-formatted Email and required Password inputs before Identity creation.
 * Inputs / Outputs & Key Dependencies:
 *   - Accepted by AuthController.Register.
 * Failure / Fallback Behavior:
 *   - Invalid email or missing fields trigger automatic HTTP 400 validation responses.
 */

using System.ComponentModel.DataAnnotations;

namespace ThreatLens.Api.DTOs
{
    public class RegisterRequestDto
    {
        [Required, EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required]
        public string Password { get; set; } = string.Empty;
    }
}
