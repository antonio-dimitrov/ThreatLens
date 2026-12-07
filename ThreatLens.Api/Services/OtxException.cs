/*
 * File: Services/OtxException.cs
 * Purpose:
 *   Domain-specific exception representing AlienVault OTX upstream failures with a mapped HTTP status code.
 * Responsibilities:
 *   - Carries a safe message, HTTP StatusCode, and optional inner exception for ProblemDetails mapping.
 * Inputs / Outputs & Key Dependencies:
 *   - Handled by Infrastructure/GlobalExceptionHandler.cs when thrown directly.
 * Failure / Fallback Behavior:
 *   - Note: OtxService.GetNormalizedReportSafeAsync normally returns degraded OtxNormalizedData
 *     instead of throwing so multi-source scans stay non-blocking.
 */

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Exception representing an AlienVault OTX upstream failure with an associated HTTP status code.
    /// </summary>
    public class OtxException : Exception
    {
        public int StatusCode { get; }

        public OtxException(string message, int statusCode, Exception? inner = null)
            : base(message, inner)
        {
            StatusCode = statusCode;
        }
    }
}
