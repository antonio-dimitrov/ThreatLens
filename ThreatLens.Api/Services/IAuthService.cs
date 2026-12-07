/*
 * File: Services/IAuthService.cs
 * Purpose:
 *   Service abstraction decoupling authentication and account deletion operations from controllers.
 * Responsibilities:
 *   - Declares LoginAsync, RegisterAsync, and DeleteUserAsync contracts implemented by AuthService.
 * Inputs / Outputs & Key Dependencies:
 *   - Registered as scoped IAuthService -> AuthService in ServiceCollectionExtensions.
 *   - Injected into AuthController and ProfileController.
 * Failure / Fallback Behavior:
 *   - Contract returns null token or (Succeeded = false, Errors) tuples instead of throwing on normal auth failures.
 */

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Contract for user authentication, registration, and self-service account deletion.
    /// </summary>
    public interface IAuthService
    {
        Task<string?> LoginAsync(string email, string password);
        Task<(bool Succeeded, IEnumerable<string> Errors)> RegisterAsync(string email, string password);
        Task<(bool Succeeded, IEnumerable<string> Errors)> DeleteUserAsync(string userId);
    }
}
