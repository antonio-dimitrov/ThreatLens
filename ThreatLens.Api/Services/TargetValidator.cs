/*
 * File: Services/TargetValidator.cs
 * Purpose:
 *   Input validation and classification helper determining whether a scan target is a valid
 *   IPv4/IPv6 address or domain name before any external API calls are made.
 * Responsibilities:
 *   - Classifies trimmed input strings into TargetType.IpAddress (via IPAddress.TryParse),
 *     TargetType.Domain (RFC-compatible regex <= 253 chars), or null if invalid.
 * Inputs / Outputs & Key Dependencies:
 *   - Input: raw target string; Output: TargetType? or bool.
 *   - Used by ScanService and ComparisonService prior to calling VirusTotalService or OtxService.
 * Failure / Fallback Behavior:
 *   - Returns null/false on empty, whitespace, or malformed inputs so controllers return HTTP 400.
 */

using System.Net;
using System.Text.RegularExpressions;
using ThreatLens.Api.Models;

namespace ThreatLens.Api.Services
{
    /// <summary>
    /// Validates and classifies raw scan targets into Domain or IpAddress indicators.
    /// </summary>
    public class TargetValidator
    {
        /// <summary>Returns TargetType.IpAddress, TargetType.Domain, or null if the target is invalid.</summary>
        public static TargetType? GetTargetType(string? target)
        {
            if (string.IsNullOrWhiteSpace(target))
                return null;

            target = target.Trim();

            if (IsValidIpAddress(target))
                return TargetType.IpAddress;

            if (IsValidDomain(target))
                return TargetType.Domain;

            return null;
        }

        public static bool IsValidTarget(string? target) //<-input can be null
        {
            return GetTargetType(target) != null;
        }


        private static bool IsValidIpAddress(string target)
        {
            return IPAddress.TryParse(target, out _);
        }

        private static bool IsValidDomain(string target)
        {
            if (target.Length > 253)
                return false;

            const string domainPattern =
                @"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$";

            return Regex.IsMatch(target, domainPattern);
        }
    }
}

