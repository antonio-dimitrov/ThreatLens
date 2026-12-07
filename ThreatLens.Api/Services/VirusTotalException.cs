/*
 * File: Services/VirusTotalException.cs
 * Purpose:
 *   Domain-specific exception representing upstream failures from VirusTotal API v3 along with
 *   a safe, client-facing message and mapped HTTP status code.
 * Responsibilities:
 *   - Carries StatusCode (422, 429, 502, 504) and optional inner exception for structured logging.
 * Inputs / Outputs & Key Dependencies:
 *   - Thrown by VirusTotalService; caught by ComparisonService (for partial-source fallback)
 *     and GlobalExceptionHandler (converted to application/problem+json ProblemDetails).
 * Failure / Fallback Behavior:
 *   - Prevents leaking raw upstream payloads or API keys to clients.
 */

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Exception representing a translated VirusTotal v3 upstream failure with an HTTP status code.
    /// </summary>
    public class VirusTotalException : Exception
    {
        public int StatusCode { get; }

        public VirusTotalException(string message, int statusCode, Exception? inner = null)
            : base(message, inner)
        {
            StatusCode = statusCode;
        }
    }
}

