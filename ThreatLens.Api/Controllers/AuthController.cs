/*
 * File: Controllers/AuthController.cs
 * Purpose:
 *   Public (anonymous) authentication controller handling account registration and JWT issuance.
 * Responsibilities:
 *   - POST /api/auth/register: creates an ApplicationUser via Identity UserManager and assigns the Guest role.
 *   - POST /api/auth/jwt-login: verifies credentials via IAuthService and returns a signed Bearer JWT.
 * Inputs / Outputs & Key Dependencies:
 *   - Inputs: RegisterRequestDto, JwtLoginRequestDto.
 *   - Outputs: 200 { Message } / 400 IdentityError[] on register; 200 { accessToken, tokenType, expiresIn } / 401 on login.
 *   - Depends on IAuthService, UserManager<ApplicationUser>, and AppRoles.
 * Failure / Fallback Behavior:
 *   - Returns 400 with Identity validation errors on weak passwords/duplicate emails.
 *   - Returns generic 401 message on invalid credentials or locked-out accounts (no user enumeration).
 */

using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Controllers
{
    /// <summary>
    /// Handles anonymous user registration and JWT login endpoints under /api/auth.
    /// </summary>
    [ApiController]
    [Route("api/auth")]
    public class AuthController : ControllerBase
    {
        private readonly IAuthService _authService;
        private readonly UserManager<ApplicationUser> _userManager; 

        public AuthController(IAuthService authService, UserManager<ApplicationUser> userManager)
        {
            _authService = authService;
            _userManager = userManager; 
        }

        /// <summary>Registers a new user account and assigns the default Guest role.</summary>
        [HttpPost("register")]
        public async Task<IActionResult> Register(RegisterRequestDto request) 
        {
           
            var user = new ApplicationUser { UserName = request.Email, Email = request.Email };
            var result = await _userManager.CreateAsync(user, request.Password);

            if (result.Succeeded)
            {
                
                await _userManager.AddToRoleAsync(user, AppRoles.Guest);

                return Ok(new { Message = "Registration successful" });
            }

            return BadRequest(result.Errors);
        }

        /// <summary>Authenticates a user by email and password and issues a Bearer JWT.</summary>
        [HttpPost("jwt-login")]
        public async Task<IActionResult> JwtLogin(JwtLoginRequestDto request)
        {
            var token = await _authService.LoginAsync(
                request.Email,
                request.Password);

            if (token == null)
            {
                return Unauthorized(new
                {
                    message = "Invalid email or password."
                });
            }

            return Ok(new
            {
                accessToken = token,
                tokenType = "Bearer",
                expiresIn = 1800
            });
        }
    }
}