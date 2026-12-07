/*
 * File: Services/VirusTotalService.cs
 * Purpose:
 *   Typed external HTTP client for Threat Intelligence API #1 (VirusTotal API v3).
 * Responsibilities:
 *   - Queries VirusTotal v3 IP address (ip_addresses/{ip}) and domain (domains/{domain}) endpoints
 *     with URL-escaped paths and per-request x-apikey authentication headers.
 *   - Deserializes responses into Models/VirusTotal/* contracts.
 * Inputs / Outputs & Key Dependencies:
 *   - Registered as a typed HttpClient (BaseAddress https://www.virustotal.com/api/v3/, Timeout 15s).
 *   - Reads secret VirusTotal:ApiKey from IConfiguration (User Secrets / env vars).
 *   - Consumed by ScanService and ComparisonService.
 * Failure / Fallback Behavior:
 *   - Translates timeouts -> 504, network/JSON/empty/5xx -> 502, 404 -> 422, 429 -> 429 via VirusTotalException.
 *   - Throws InvalidOperationException if VirusTotal:ApiKey is missing.
 */

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using ThreatLens.Api.Models.VirusTotal;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Typed HTTP client for querying IP address and domain threat reports from VirusTotal API v3.
    /// </summary>
    public class VirusTotalService
    {
        private readonly HttpClient _httpClient;
        private readonly IConfiguration _configuration;
        private readonly ILogger<VirusTotalService> _logger;

        public VirusTotalService(
            HttpClient httpClient,
            IConfiguration configuration,
            ILogger<VirusTotalService> logger)
        {
            _httpClient = httpClient;
            _configuration = configuration;
            _logger = logger;
        }
        /// <summary>Fetches a VirusTotal v3 threat report for an IPv4/IPv6 address.</summary>
        public Task<VirusTotalIPResponse> GetIpReportAsync(string ipAddress, CancellationToken cancellationToken = default) =>
           GetAsync<VirusTotalIPResponse>($"ip_addresses/{Uri.EscapeDataString(ipAddress)}", cancellationToken);


        /// <summary>Fetches a VirusTotal v3 threat report for a domain name.</summary>
        public Task<VirusTotalDomainResponse> GetDomainReportAsync(string domain, CancellationToken cancellationToken = default) =>
            GetAsync<VirusTotalDomainResponse>($"domains/{Uri.EscapeDataString(domain)}", cancellationToken);


        private async Task<T> GetAsync<T>(string path, CancellationToken cancellationToken)
        {
            var apiKey = _configuration["VirusTotal:ApiKey"];

            if (string.IsNullOrWhiteSpace(apiKey))
                throw new InvalidOperationException("VirusTotal API key is not configured.");

            using var request = new HttpRequestMessage(HttpMethod.Get, path);
            request.Headers.Add("x-apikey", apiKey);

            HttpResponseMessage response;

            try
            {
                response = await _httpClient.SendAsync(request, cancellationToken);
            }
            catch (TaskCanceledException ex)
            {
                throw new VirusTotalException(
                    "The scan provider took too long to respond. Please try again.", 504, ex);
            }
            catch (HttpRequestException ex)
            {
                throw new VirusTotalException(
                    "Could not reach the scan provider. Please try again later.", 502, ex);
            }

            using (response)
            {
                if (!response.IsSuccessStatusCode)
                {
                    var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
                    _logger.LogWarning(
                        "VirusTotal returned {StatusCode} for {Path}: {Body}",
                        (int)response.StatusCode, path, errorBody);

                    throw response.StatusCode switch
                    {
                        HttpStatusCode.NotFound => new VirusTotalException(
                            "No report is available for this target.", 422),

                        HttpStatusCode.TooManyRequests => new VirusTotalException(
                            "Scan limit reached. Please try again in a minute.", 429),

                        //anything else
                        _ => new VirusTotalException(
                            "The scan provider is currently unavailable.", 502)
                    };
                }

                try
                {
                    var report = await response.Content.ReadFromJsonAsync<T>(cancellationToken: cancellationToken);

                    return report ?? throw new VirusTotalException(
                        "The scan provider returned an empty report.", 502);
                }
                catch (JsonException ex)
                {
                    throw new VirusTotalException(
                        "The scan provider returned an unreadable report.", 502, ex);
                }
            }

        }
    }
}
