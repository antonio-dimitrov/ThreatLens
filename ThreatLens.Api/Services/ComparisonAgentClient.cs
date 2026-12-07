/*
 * File: Services/ComparisonAgentClient.cs
 * Purpose:
 *   Typed HTTP client connecting ThreatLens.Api to the standalone Cloudflare Agent Worker
 *   (cloudflare-agent) over POST /api/compare.
 * Responsibilities:
 *   - Serializes normalized VirusTotal + AlienVault OTX payloads and attaches the server-to-server
 *     Bearer shared secret (CloudflareAgent:SharedSecret).
 *   - Deserializes and structurally validates ComparisonReportDto responses, normalizes X-Comparison-Mode
 *     (cloudflare-agent vs. agent-fallback), and captures X-Comparison-Model metadata.
 * Inputs / Outputs & Key Dependencies:
 *   - Registered as a typed HttpClient (BaseAddress from CloudflareAgent:BaseUrl, Timeout 30s).
 *   - Reads secret CloudflareAgent:SharedSecret from IConfiguration (User Secrets / env vars).
 *   - Returns ComparisonAgentResult to ComparisonService.
 * Failure / Fallback Behavior:
 *   - Translates missing secret, network errors, timeouts (504), auth errors, 5xx responses, and
 *     empty/malformed JSON payloads into ComparisonAgentException so ComparisonService can cleanly
 *     fall back to LocalComparisonReportBuilder without failing the user's scan.
 */

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using ThreatLens.Api.DTOs;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Wraps a validated ComparisonReportDto with its raw JSON and generation metadata for SQL Server storage.
    /// </summary>
    public record ComparisonAgentResult(
        ComparisonReportDto Report,
        string RawReportJson,
        string GenerationMode,
        string? ModelUsed);

    /// <summary>
    /// Typed HTTP client invoking the standalone Cloudflare Comparison Agent Worker.
    /// </summary>
    public class ComparisonAgentClient
    {
        private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

        private readonly HttpClient _httpClient;
        private readonly IConfiguration _configuration;
        private readonly ILogger<ComparisonAgentClient> _logger;

        public ComparisonAgentClient(
            HttpClient httpClient,
            IConfiguration configuration,
            ILogger<ComparisonAgentClient> logger)
        {
            _httpClient = httpClient;
            _configuration = configuration;
            _logger = logger;
        }

        /// <summary>
        /// Posts normalized multi-source inputs to cloudflare-agent and returns a structurally validated report result.
        /// </summary>
        public async Task<ComparisonAgentResult> CompareAsync(
            object requestPayload,
            CancellationToken cancellationToken = default)
        {
            var sharedSecret = _configuration["CloudflareAgent:SharedSecret"];
            if (string.IsNullOrWhiteSpace(sharedSecret))
            {
                _logger.LogError("CloudflareAgent:SharedSecret is not configured.");
                throw new ComparisonAgentException(
                    "The comparison agent is not configured on this server.",
                    502);
            }

            var jsonBody = JsonSerializer.Serialize(requestPayload, JsonOptions);
            using var request = new HttpRequestMessage(HttpMethod.Post, "api/compare");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", sharedSecret.Trim());
            request.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");

            HttpResponseMessage response;
            try
            {
                response = await _httpClient.SendAsync(request, cancellationToken);
            }
            catch (TaskCanceledException ex)
            {
                throw new ComparisonAgentException(
                    "The comparison agent took too long to respond. Please try again.",
                    504,
                    ex);
            }
            catch (HttpRequestException ex)
            {
                throw new ComparisonAgentException(
                    "Could not reach the comparison agent. Ensure cloudflare-agent is running and try again.",
                    502,
                    ex);
            }

            using (response)
            {
                var responseBody = await response.Content.ReadAsStringAsync(cancellationToken);

                if (!response.IsSuccessStatusCode)
                {
                    _logger.LogWarning(
                        "Cloudflare comparison agent returned {StatusCode}: {Body}",
                        (int)response.StatusCode,
                        responseBody);

                    if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                    {
                        throw new ComparisonAgentException(
                            "The comparison agent rejected authentication credentials.",
                            502);
                    }

                    throw new ComparisonAgentException(
                        "The comparison agent could not complete the analysis.",
                        502);
                }

                ComparisonReportDto? report;
                try
                {
                    report = JsonSerializer.Deserialize<ComparisonReportDto>(responseBody, JsonOptions);
                }
                catch (JsonException ex)
                {
                    throw new ComparisonAgentException(
                        "The comparison agent returned an unreadable report.",
                        502,
                        ex);
                }

                if (!IsValidReport(report))
                {
                    throw new ComparisonAgentException(
                        "The comparison agent returned an incomplete or malformed report.",
                        502);
                }

                var rawMode = response.Headers.TryGetValues("X-Comparison-Mode", out var modeValues)
                    ? modeValues.FirstOrDefault()
                    : report!.GenerationMode;

                var normalizedMode = NormalizeGenerationMode(rawMode);
                report!.GenerationMode = normalizedMode;

                var modelUsed = response.Headers.TryGetValues("X-Comparison-Model", out var modelValues)
                    ? modelValues.FirstOrDefault()
                    : null;

                var canonicalJson = JsonSerializer.Serialize(report, JsonOptions);

                return new ComparisonAgentResult(report, canonicalJson, normalizedMode, modelUsed);
            }
        }

        private static bool IsValidReport(ComparisonReportDto? report)
        {
            if (report == null)
                return false;

            if (string.IsNullOrWhiteSpace(report.ExecutiveSummary))
                return false;

            if (report.Verdict is not ("malicious" or "suspicious" or "clean" or "inconclusive"))
                return false;

            if (report.Source1Summary == null || report.Source2Summary == null)
                return false;

            if (string.IsNullOrWhiteSpace(report.Source1Summary.Provider) ||
                string.IsNullOrWhiteSpace(report.Source2Summary.Provider))
                return false;

            return true;
        }

        private static string NormalizeGenerationMode(string? mode) =>
            mode?.Trim().ToLowerInvariant() switch
            {
                "cloudflare-agent" or "ai" => "cloudflare-agent",
                "agent-fallback" or "fallback" => "agent-fallback",
                "local-fallback" => "local-fallback",
                _ => "cloudflare-agent"
            };
    }
}
