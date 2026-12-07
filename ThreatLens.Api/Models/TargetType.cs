/*
 * File: Models/TargetType.cs
 * Purpose:
 *   Domain enum distinguishing supported ThreatLens scan indicator types (Domain vs. IpAddress).
 * Responsibilities:
 *   - Drives endpoint routing in VirusTotalService, OtxService, ScanService, and ComparisonService.
 * Inputs / Outputs & Key Dependencies:
 *   - Stored as a string (max length 20) on Scans.TargetType in ThreatLensContext.
 *   - Produced by Services/TargetValidator.cs.
 * Failure / Fallback Behavior:
 *   - None (closed enum).
 */

namespace ThreatLens.Api.Models
{
    /// <summary>Supported indicator target types for ThreatLens scans.</summary>
    public enum TargetType
    {
        Domain, IpAddress
    }
}
