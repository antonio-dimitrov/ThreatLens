/*
 * File: Models/Otx/OtxGeneralResponse.cs
 * Purpose:
 *   JSON deserialization models for raw responses from AlienVault OTX API v1 /general indicator endpoints.
 * Responsibilities:
 *   - Maps snake_case OTX payload fields (pulse_info, pulses, malware_families, attack_ids,
 *     targeted_countries, validation, country_code, asn, reputation) via [JsonPropertyName].
 *   - Uses JsonElement for polymorphic OTX fields (adversary, malware_families, attack_ids) that OTX
 *     returns as either strings or objects depending on pulse schema.
 * Inputs / Outputs & Key Dependencies:
 *   - Deserialized exclusively by Services/OtxService.cs and normalized into OtxNormalizedData.
 * Failure / Fallback Behavior:
 *   - Nullable properties and JsonElement typing prevent JsonException crashes on sparse or variant OTX payloads.
 */

using System.Text.Json;
using System.Text.Json.Serialization;

namespace ThreatLens.Api.Models.Otx
{
    /// <summary>Root JSON contract returned by AlienVault OTX v1 /indicators/{type}/{target}/general.</summary>
    public class OtxGeneralResponse
    {
        [JsonPropertyName("indicator")]
        public string? Indicator { get; set; }

        [JsonPropertyName("reputation")]
        public int? Reputation { get; set; }

        [JsonPropertyName("country_code")]
        public string? CountryCode { get; set; }

        [JsonPropertyName("asn")]
        public string? Asn { get; set; }

        [JsonPropertyName("pulse_info")]
        public OtxPulseInfo? PulseInfo { get; set; }

        [JsonPropertyName("validation")]
        public List<OtxValidationItem>? Validation { get; set; }
    }

    public class OtxPulseInfo
    {
        [JsonPropertyName("count")]
        public int Count { get; set; }

        [JsonPropertyName("pulses")]
        public List<OtxPulseItem>? Pulses { get; set; }
    }

    public class OtxPulseItem
    {
        [JsonPropertyName("id")]
        public string? Id { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("created")]
        public string? Created { get; set; }

        [JsonPropertyName("modified")]
        public string? Modified { get; set; }

        [JsonPropertyName("adversary")]
        public JsonElement? Adversary { get; set; }

        [JsonPropertyName("malware_families")]
        public List<JsonElement>? MalwareFamilies { get; set; }

        [JsonPropertyName("attack_ids")]
        public List<JsonElement>? AttackIds { get; set; }

        [JsonPropertyName("tags")]
        public List<string>? Tags { get; set; }

        [JsonPropertyName("targeted_countries")]
        public List<string>? TargetedCountries { get; set; }
    }

    public class OtxValidationItem
    {
        [JsonPropertyName("source")]
        public string? Source { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("message")]
        public string? Message { get; set; }
    }
}
