/*
 * File: DTOs/UpdatePictureDto.cs
 * Purpose:
 *   HTTP request payload contract for updating an authenticated user's avatar via PUT /api/profile/picture.
 * Responsibilities:
 *   - Carries the new PictureUrl (URL or base64 image data URI) saved to ApplicationUser.ProfilePictureUrl.
 * Inputs / Outputs & Key Dependencies:
 *   - Accepted by ProfileController.UpdateProfilePicture.
 * Failure / Fallback Behavior:
 *   - Empty string overwrites/clears the stored picture URL if explicitly sent.
 */

namespace ThreatLens.Api.DTOs
{
    public class UpdatePictureDto
    {
        public string PictureUrl { get; set; } = string.Empty;
    }
}
