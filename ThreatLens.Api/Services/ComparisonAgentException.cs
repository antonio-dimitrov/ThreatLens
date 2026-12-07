/*
 * File: Services/ComparisonAgentException.cs
 * Purpose:
 *   Domain-specific exception representing failures communicating with cloudflare-agent or
 *   when both external threat-intelligence providers fail simultaneously.
 * Responsibilities:
 *   - Carries a safe user-facing message, HTTP StatusCode (502/504), and optional inner exception.
 * Inputs / Outputs & Key Dependencies:
 *   - Thrown by ComparisonAgentClient and ComparisonService; caught by ComparisonService (to trigger
 *     LocalComparisonReportBuilder) or GlobalExceptionHandler (mapped to ProblemDetails).
 * Failure / Fallback Behavior:
 *   - Used as a clean fallback signal when Cloudflare Agent is stopped, unreachable, or returns bad JSON.
 */

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Exception representing a Cloudflare Agent failure or total multi-source lookup failure.
    /// </summary>
    public class ComparisonAgentException : Exception
    {
        public int StatusCode { get; }

        public ComparisonAgentException(string message, int statusCode, Exception? inner = null)
            : base(message, inner)
        {
            StatusCode = statusCode;
        }
    }
}
