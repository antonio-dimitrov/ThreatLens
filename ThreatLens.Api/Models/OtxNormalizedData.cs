/*
 * File: Models/OtxNormalizedData.cs
 * Purpose:
 *   In-memory normalized domain models representing cleaned AlienVault OTX indicator intelligence.
 * Responsibilities:
 *   - Defines OtxPulseSummary, OtxValidationFlag, OtxNormalizedPayload (serialized into OtxScan.NormalizedJson),
 *     and OtxNormalizedData (the canonical output of OtxService consumed by ComparisonService and
 *     LocalComparisonReportBuilder).
 * Inputs / Outputs & Key Dependencies:
 *   - Produced by Services/OtxService.cs from Models/Otx/OtxGeneralResponse.cs.
 *   - Rehydrated from OtxScan entities by ComparisonService and ScanMappings.
 * Failure / Fallback Behavior:
 *   - Defaults Status to "error" and DerivedVerdict to "unknown" with empty collections so downstream
 *     analyzers never encounter null lists on degraded OTX responses.
 */

namespace ThreatLens.Api.Models
{
    /// <summary>Normalized summary of an individual AlienVault OTX threat pulse.</summary>
    public class OtxPulseSummary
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

    public class OtxValidationFlag
    {
        public string Source { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Message { get; set; } = string.Empty;
    }

    public class OtxNormalizedPayload
    {
        public List<OtxPulseSummary> Pulses { get; set; } = new();
        public List<string> Adversaries { get; set; } = new();
        public List<string> MalwareFamilies { get; set; } = new();
        public List<string> AttackIds { get; set; } = new();
        public List<string> Tags { get; set; } = new();
        public List<OtxValidationFlag> ValidationFlags { get; set; } = new();
    }

    public class OtxNormalizedData
    {
        public string Status { get; set; } = "error";
        public string? ErrorMessage { get; set; }
        public string Indicator { get; set; } = string.Empty;
        public string IndicatorType { get; set; } = string.Empty;
        public int PulseCount { get; set; }
        public int? Reputation { get; set; }
        public string? CountryCode { get; set; }
        public string? Asn { get; set; }
        public string DerivedVerdict { get; set; } = "unknown";
        public List<OtxPulseSummary> Pulses { get; set; } = new();
        public List<string> Adversaries { get; set; } = new();
        public List<string> MalwareFamilies { get; set; } = new();
        public List<string> AttackIds { get; set; } = new();
        public List<string> Tags { get; set; } = new();
        public List<OtxValidationFlag> ValidationFlags { get; set; } = new();
        public string? RawResponseJson { get; set; }
        public DateTime RetrievedAtUtc { get; set; } = DateTime.UtcNow;
    }
}
