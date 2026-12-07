/*
 * File: Infrastructure/GlobalExceptionHandler.cs
 * Purpose:
 *   Global ASP.NET Core IExceptionHandler that converts unhandled exceptions into consistent
 *   RFC 7807 application/problem+json responses without leaking internal stack traces.
 * Responsibilities:
 *   - Maps domain/integration exceptions (VirusTotalException, OtxException, ComparisonAgentException)
 *     to their explicit HTTP status codes (422, 429, 502, 504) and safe user-facing messages.
 *   - Catches all other unexpected exceptions and responds with a generic HTTP 500 ProblemDetails payload.
 * Inputs / Outputs & Key Dependencies:
 *   - Registered in ServiceCollectionExtensions.AddErrorHandling and activated by app.UseExceptionHandler().
 *   - Depends on VirusTotalException, OtxException, ComparisonAgentException, and ILogger.
 * Failure / Fallback Behavior:
 *   - Always returns true to mark exceptions handled and prevent raw exception details from reaching clients.
 */

using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Infrastructure
{
    /// <summary>
    /// Translates integration and unhandled exceptions into RFC 7807 ProblemDetails JSON responses.
    /// </summary>
    public class GlobalExceptionHandler : IExceptionHandler
    {
        private readonly ILogger<GlobalExceptionHandler> _logger;

        public GlobalExceptionHandler(ILogger<GlobalExceptionHandler> logger)
        {
            _logger = logger;
        }

        public async ValueTask<bool> TryHandleAsync(
            HttpContext httpContext,
            Exception exception,
            CancellationToken cancellationToken)
        {


            int status;
            string title;

            if (exception is VirusTotalException vt)
            {
                status = vt.StatusCode;
                title = vt.Message;
                _logger.LogWarning(exception, "Scan provider error ({Status})", status);
            }
            else if (exception is OtxException otx)
            {
                status = otx.StatusCode;
                title = otx.Message;
                _logger.LogWarning(exception, "AlienVault OTX provider error ({Status})", status);
            }
            else if (exception is ComparisonAgentException agentEx)
            {
                status = agentEx.StatusCode;
                title = agentEx.Message;
                _logger.LogWarning(exception, "Comparison agent error ({Status})", status);
            }
            else
            {
                status = StatusCodes.Status500InternalServerError;
                title = "An unexpected error occurred."; // it is to not expose the real error 
                _logger.LogError(exception, "Unhandled exception");
            }

            httpContext.Response.StatusCode = status;

            await httpContext.Response.WriteAsJsonAsync(
                new ProblemDetails { Status = status, Title = title },
                options: null,
                contentType: "application/problem+json",
                cancellationToken: cancellationToken);

            return true;
        }
    }
}
