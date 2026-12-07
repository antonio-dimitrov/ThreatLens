/*
 * File: DTOs/OtxScanDto.cs
 * Purpose:
 *   HTTP response DTOs exposing saved AlienVault OTX (API #2) intelligence inside ScanDetailDto.
 * Responsibilities:
 *   - Defines OtxPulseSummaryDto, OtxValidationFlagDto, and OtxScanDto (status, pulse counts,
 *     malware families, adversaries, MITRE ATT&CK IDs, tags, validation flags, and timestamp).
 * Inputs / Outputs & Key Dependencies:
 *   - Nested on DTOs/ScanDetailDto.cs; mapped from Models/OtxScan.cs by ScanMappings.MapOtxScan.
 * Failure / Fallback Behavior:
 *   - Carries degraded Status (timeout, rate_limited, error, not_found) and ErrorMessage when OTX failed.
 */

namespace ThreatLens.Api.DTOs
{
    public class OtxPulseSummaryDto
    {
        public string Id { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string? Created { get; set; }
        public string? Modified { get; set; }
        public string? Adversary { get; set; }
        public List<string> MalwareFamilies { get; set; } = new();
        public List<string> AttackIds { get; set; } = new();
        public List<string> Tags { get; set; } = new();
        public List<string> TargetedCountries { get; set; } = new();
    }

    public class OtxValidationFlagDto
    {
        public string Source { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Message { get; set; } = string.Empty;
    }

    public class OtxScanDto
    {
        public string Status { get; set; } = string.Empty;
        public string? ErrorMessage { get; set; }
        public string IndicatorType { get; set; } = string.Empty;
        public int PulseCount { get; set; }
        public int? Reputation { get; set; }
        public string? CountryCode { get; set; }
        public string? Asn { get; set; }
        public string DerivedVerdict { get; set; } = string.Empty;
        public List<OtxPulseSummaryDto> Pulses { get; set; } = new();
        public List<string> Adversaries { get; set; } = new();
        public List<string> MalwareFamilies { get; set; } = new();
        public List<string> AttackIds { get; set; } = new();
        public List<string> Tags { get; set; } = new();
        public List<OtxValidationFlagDto> ValidationFlags { get; set; } = new();
        public DateTime RetrievedAtUtc { get; set; }
    }
}
