/*
 * File: DTOs/ComparisonReportDto.cs
 * Purpose:
 *   Shared HTTP and JSON persistence contract for multi-source threat comparison reports exchanged
 *   between cloudflare-agent, ThreatLens.Api, SQL Server (ReportJson), and API consumers.
 * Responsibilities:
 *   - Defines ComparisonAgreementDto, ComparisonDiscrepancyDto, SourceSummaryDto, and ComparisonReportDto
 *     (target, targetType, executiveSummary, verdict, confidenceScore, agreements, discrepancies,
 *     source1Summary, source2Summary, isPartial, generationMode, fallbackReason, generatedAt).
 * Inputs / Outputs & Key Dependencies:
 *   - Deserialized from cloudflare-agent by ComparisonAgentClient, constructed locally by
 *     LocalComparisonReportBuilder, stored in ScanComparisonReport.ReportJson, and projected by ScanMappings.
 * Failure / Fallback Behavior:
 *   - GenerationMode ("cloudflare-agent", "agent-fallback", "local-fallback"), IsPartial, and
 *     FallbackReason transparently communicate degraded source or fallback execution states.
 */

namespace ThreatLens.Api.DTOs
{
    public class ComparisonAgreementDto
    {
        public string Category { get; set; } = string.Empty;
        public string Summary { get; set; } = string.Empty;
        public List<string> Evidence { get; set; } = new();
    }

    public class ComparisonDiscrepancyDto
    {
        public string Category { get; set; } = string.Empty;
        public string Severity { get; set; } = string.Empty;
        public string Summary { get; set; } = string.Empty;
        public string Source1Claim { get; set; } = string.Empty;
        public string Source2Claim { get; set; } = string.Empty;
        public string ResolutionNote { get; set; } = string.Empty;
    }

    public class SourceSummaryDto
    {
        public string Provider { get; set; } = string.Empty;
        public string Status { get; set; } = string.Empty;
        public string Verdict { get; set; } = string.Empty;
        public List<string> KeySignals { get; set; } = new();
        public Dictionary<string, object?> Metadata { get; set; } = new();
    }

    public class ComparisonReportDto
    {
        public string Target { get; set; } = string.Empty;
        public string TargetType { get; set; } = string.Empty;
        public string ExecutiveSummary { get; set; } = string.Empty;
        public string Verdict { get; set; } = string.Empty;
        public int ConfidenceScore { get; set; }
        public List<ComparisonAgreementDto> Agreements { get; set; } = new();
        public List<ComparisonDiscrepancyDto> Discrepancies { get; set; } = new();
        public SourceSummaryDto Source1Summary { get; set; } = new();
        public SourceSummaryDto Source2Summary { get; set; } = new();
        public bool IsPartial { get; set; }
        public string GenerationMode { get; set; } = "cloudflare-agent";
        public string? FallbackReason { get; set; }
        public DateTime GeneratedAt { get; set; }
    }
}
