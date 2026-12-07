/*
 * File: DTOs/ScanMappings.cs
 * Purpose:
 *   Centralized static mapping extensions projecting EF Core Scan entities and AdminScanItem records
 *   into public HTTP response DTOs without leaking persistence models.
 * Responsibilities:
 *   - Maps Scan -> ScanResponseDto, Scan -> ScanDetailDto, AdminScanItem -> AdminScanDto, and
 *     AdminScanItem -> AdminScanDetailDto (mapping Scan.CreatedAtUtc -> CreatedAt).
 *   - Hydrates child DomainScanDto, IpScanDto, OtxScanDto (deserialized from OtxScan.NormalizedJson),
 *     and ComparisonReportDto (deserialized from ScanComparisonReport.ReportJson with GenerationMode backfill).
 * Inputs / Outputs & Key Dependencies:
 *   - Consumed by ScansController and AdminScansController.
 *   - Depends on Models/*, Services/AdminScanItem, and DTOs/*.
 * Failure / Fallback Behavior:
 *   - Catches JsonException when deserializing saved NormalizedJson or ReportJson, falling back to
 *     empty lists or null ComparisonReport instead of crashing scan history reads.
 */

using System.Text.Json;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.DTOs
{
    /// <summary>
    /// Static extension mappers converting Scan entities and AdminScanItem records into API response DTOs.
    /// </summary>
    public static class ScanMappings
    {
        private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

        public static T MapBase<T>(this Scan scan) where T : ScanResponseDto, new() => new()
        {
            Id = scan.Id,
            Target = scan.Target,
            TargetType = scan.TargetType.ToString(),
            CreatedAt = scan.CreatedAtUtc,
            Reputation = scan.Reputation,
            MaliciousDetections = scan.MaliciousDetections,
            SuspiciousDetections = scan.SuspiciousDetections,
            HarmlessDetections = scan.HarmlessDetections,
            UndetectedDetections = scan.UndetectedDetections
        };

        /// <summary>Projects a Scan entity into its summary list DTO.</summary>
        public static ScanResponseDto ToDto(this Scan scan) => scan.MapBase<ScanResponseDto>();

        /// <summary>Projects a Scan entity and all loaded child records into a full detail DTO.</summary>
        public static ScanDetailDto ToDetailDto(this Scan scan)
        {
            var dto = scan.MapBase<ScanDetailDto>();
            FillDetails(dto, scan);
            return dto;
        }

        public static AdminScanDto ToAdminDto(this AdminScanItem item)
        {
            var dto = item.Scan.MapBase<AdminScanDto>();
            dto.UserId = item.Scan.UserId;
            dto.UserEmail = item.UserEmail;
            return dto;
        }

        public static AdminScanDetailDto ToAdminDetailDto(this AdminScanItem item)
        {
            var dto = item.Scan.MapBase<AdminScanDetailDto>();
            FillDetails(dto, item.Scan);
            dto.UserId = item.Scan.UserId;
            dto.UserEmail = item.UserEmail;
            return dto;
        }

        private static void FillDetails(ScanDetailDto dto, Scan scan)
        {
            if (scan.DomainScan != null)
                dto.Domain = new DomainScanDto
                {
                    Registrar = scan.DomainScan.Registrar,
                    Tld = scan.DomainScan.Tld,
                    CreationDateUtc = scan.DomainScan.CreationDateUtc
                };

            if (scan.IpScan != null)
                dto.Ip = new IpScanDto
                {
                    Country = scan.IpScan.Country,
                    AsOwner = scan.IpScan.AsOwner,
                    Asn = scan.IpScan.Asn,
                    Network = scan.IpScan.Network
                };

            if (scan.OtxScan != null)
                dto.Otx = MapOtxScan(scan.OtxScan);

            if (scan.ComparisonReport != null && !string.IsNullOrWhiteSpace(scan.ComparisonReport.ReportJson))
            {
                try
                {
                    var deserialized = JsonSerializer.Deserialize<ComparisonReportDto>(
                        scan.ComparisonReport.ReportJson,
                        JsonOptions);

                    if (deserialized != null && string.IsNullOrWhiteSpace(deserialized.GenerationMode))
                    {
                        deserialized.GenerationMode = scan.ComparisonReport.GenerationMode switch
                        {
                            "ai" => "cloudflare-agent",
                            "fallback" => "agent-fallback",
                            var other when !string.IsNullOrWhiteSpace(other) => other,
                            _ => "cloudflare-agent"
                        };
                    }

                    dto.ComparisonReport = deserialized;
                }
                catch (JsonException)
                {
                    dto.ComparisonReport = null;
                }
            }
        }

        /// <summary>Projects an OtxScan entity (including deserialized NormalizedJson) into an OtxScanDto.</summary>
        public static OtxScanDto MapOtxScan(OtxScan otx)
        {
            OtxNormalizedPayload? payload = null;
            if (!string.IsNullOrWhiteSpace(otx.NormalizedJson))
            {
                try
                {
                    payload = JsonSerializer.Deserialize<OtxNormalizedPayload>(otx.NormalizedJson, JsonOptions);
                }
                catch (JsonException)
                {
                    payload = null;
                }
            }

            return new OtxScanDto
            {
                Status = otx.Status,
                ErrorMessage = otx.ErrorMessage,
                IndicatorType = otx.IndicatorType,
                PulseCount = otx.PulseCount,
                Reputation = otx.Reputation,
                CountryCode = otx.CountryCode,
                Asn = otx.Asn,
                DerivedVerdict = otx.DerivedVerdict,
                Pulses = (payload?.Pulses ?? new List<OtxPulseSummary>())
                    .Select(p => new OtxPulseSummaryDto
                    {
                        Id = p.Id,
                        Name = p.Name,
                        Created = p.Created,
                        Modified = p.Modified,
                        Adversary = p.Adversary,
                        MalwareFamilies = p.MalwareFamilies,
                        AttackIds = p.AttackIds,
                        Tags = p.Tags,
                        TargetedCountries = p.TargetedCountries
                    })
                    .ToList(),
                Adversaries = payload?.Adversaries ?? new List<string>(),
                MalwareFamilies = payload?.MalwareFamilies ?? new List<string>(),
                AttackIds = payload?.AttackIds ?? new List<string>(),
                Tags = payload?.Tags ?? new List<string>(),
                ValidationFlags = (payload?.ValidationFlags ?? new List<OtxValidationFlag>())
                    .Select(v => new OtxValidationFlagDto
                    {
                        Source = v.Source,
                        Name = v.Name,
                        Message = v.Message
                    })
                    .ToList(),
                RetrievedAtUtc = otx.RetrievedAtUtc
            };
        }
    }
}
