/**
 * File: src/fallback.ts
 * Purpose:
 *   Worker-side deterministic comparison report builder invoked when Cloudflare Workers AI fails,
 *   hits daily neuron limits, times out, or produces invalid structured output.
 * Responsibilities:
 *   - Assembles a complete, schema-valid ComparisonReport directly from PreAnalysis facts.
 *   - Sets generationMode="agent-fallback", records a safe fallbackReason, caps confidenceScore
 *     (<= 60 if external source is partial, <= 75 if both sources succeeded), and preserves isPartial.
 * Inputs / Outputs & Key Dependencies:
 *   - Inputs: ComparisonRequest, PreAnalysis (from src/analyzer.ts), optional aiFallbackReason.
 *   - Output: ComparisonReport consumed by src/agent.ts.
 * Failure / Fallback Behavior:
 *   - Pure deterministic function with zero network calls; guarantees ComparisonAgent returns a valid JSON report.
 */

import type { PreAnalysis } from "./analyzer.ts";
import type { ComparisonReport, ComparisonRequest } from "./schemas.ts";

/**
 * Builds a schema-valid deterministic ComparisonReport when Workers AI synthesis is unavailable.
 */
export function buildDeterministicReport(
  request: ComparisonRequest,
  pre: PreAnalysis,
  aiFallbackReason?: string
): ComparisonReport {
  const parts: string[] = [];

  if (pre.source1Degraded && !pre.source2Degraded) {
    parts.push(
      `VirusTotal data was unavailable (${request.source1.status}), so this partial comparison for ${request.target} relies on AlienVault OTX (${request.source2.pulseCount} pulse(s), verdict: ${pre.source2Verdict}).`
    );
  } else if (pre.source2Degraded && !pre.source1Degraded) {
    parts.push(
      `AlienVault OTX data was unavailable (${request.source2.status}), so this partial comparison for ${request.target} relies on VirusTotal (${request.source1.maliciousDetections ?? 0} malicious / ${request.source1.suspiciousDetections ?? 0} suspicious detections, verdict: ${pre.source1Verdict}).`
    );
  } else if (pre.source1Degraded && pre.source2Degraded) {
    parts.push(
      `Both threat-intelligence providers were unavailable for ${request.target}, making the assessment inconclusive.`
    );
  } else if (pre.source1Verdict === pre.source2Verdict) {
    parts.push(
      `VirusTotal and AlienVault OTX agree that ${request.target} is ${pre.baselineVerdict}.`
    );
    parts.push(
      `VirusTotal reports ${request.source1.maliciousDetections ?? 0} malicious and ${request.source1.suspiciousDetections ?? 0} suspicious detections, while AlienVault OTX references ${request.source2.pulseCount} community threat pulse(s).`
    );
  } else {
    parts.push(
      `VirusTotal (${pre.source1Verdict}) and AlienVault OTX (${pre.source2Verdict}) show differing signals for ${request.target}, resulting in an overall ${pre.baselineVerdict} verdict.`
    );
    parts.push(
      `VirusTotal reports ${request.source1.maliciousDetections ?? 0} malicious detections compared to ${request.source2.pulseCount} OTX community threat pulse(s).`
    );
  }

  if (aiFallbackReason) {
    parts.push(
      "AI narrative synthesis was unavailable, so this report was produced using deterministic rule analysis."
    );
  }

  return {
    target: request.target,
    targetType: request.targetType,
    executiveSummary: parts.join(" "),
    verdict: pre.baselineVerdict,
    confidenceScore: Math.min(pre.baselineConfidence, pre.isPartial ? 60 : 75),
    agreements: pre.agreements,
    discrepancies: pre.discrepancies,
    source1Summary: pre.source1Summary,
    source2Summary: pre.source2Summary,
    isPartial: pre.isPartial,
    generationMode: "agent-fallback",
    fallbackReason: aiFallbackReason
      ? "Workers AI synthesis was unavailable; generated via Cloudflare Agent deterministic fallback."
      : null,
    generatedAt: new Date().toISOString(),
  };
}
