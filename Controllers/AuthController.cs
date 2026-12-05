using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using ThreatLens.Api.DTOs;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Controllers
{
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