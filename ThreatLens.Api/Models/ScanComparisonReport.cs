/*
 * File: Models/ScanComparisonReport.cs
 * Purpose:
 *   1:1 EF Core entity persisting the structured multi-source comparison report in ScanComparisonReports.
 * Responsibilities:
 *   - Stores indexed summary fields (Verdict, ConfidenceScore, ExecutiveSummary, IsPartial,
 *     GenerationMode, ModelUsed, GeneratedAtUtc) plus the complete ReportJson payload.
 *   - Allows history views (GET /api/scans/{id} and GET /api/admin/scans/{id}) to serve saved reports
 *     directly from SQL Server without re-invoking external APIs or Workers AI.
 * Inputs / Outputs & Key Dependencies:
 *   - Linked 1:1 with Models/Scan.cs via shared PK ScanId (DeleteBehavior.Cascade) in ThreatLensContext.
 *   - Populated by ComparisonService (from ComparisonAgentClient or LocalComparisonReportBuilder).
 * Failure / Fallback Behavior:
 *   - GenerationMode ("cloudflare-agent", "agent-fallback", "local-fallback") and IsPartial record
 *     whether fallback synthesis or partial external API data occurred.
 */

namespace ThreatLens.Api.Models
{
    /// <summary>
    /// Persisted multi-source comparison report linked 1:1 with a Scan in the ScanComparisonReports table.
    /// </summary>
    public class ScanComparisonReport
    {
        public int ScanId { get; set; }
        public Scan Scan { get; set; } = null!;

        public string Verdict { get; set; } = string.Empty;
        public int ConfidenceScore { get; set; }
        public string ExecutiveSummary { get; set; } = string.Empty;
        public bool IsPartial { get; set; }
        public string GenerationMode { get; set; } = "ai";
        public string? ModelUsed { get; set; }

        public string ReportJson { get; set; } = string.Empty;
        public DateTime GeneratedAtUtc { get; set; } = DateTime.UtcNow;
    }
}
