using Microsoft.AspNetCore.Identity;

namespace ThreatLens.Api.Models
{
    public class ApplicationUser : IdentityUser
    {
        public string? ProfilePictureUrl { get; set; }
    }
}