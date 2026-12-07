/**
 * File: src/schemas.ts
 * Purpose:
 *   Single source of truth for strict Zod v4 runtime validation schemas and inferred TypeScript types
 *   governing cloudflare-agent HTTP inputs, Workers AI structured outputs, and ComparisonReport responses.
 * Responsibilities:
 *   - Defines ComparisonRequestSchema (VirusTotalInputSchema + OtxInputSchema) for validating
 *     incoming POST /api/compare payloads from ThreatLens.Api.
 *   - Defines AiSynthesisOutputSchema passed to AI SDK Output.object({ schema }) for Workers AI.
 *   - Defines ComparisonReportSchema matching ThreatLens.Api/DTOs/ComparisonReportDto.cs.
 * Inputs / Outputs & Key Dependencies:
 *   - Depends solely on zod (v4); imported across src/index.ts, src/agent.ts, src/analyzer.ts, and src/fallback.ts.
 * Failure / Fallback Behavior:
 *   - Schema validation failures reject invalid HTTP requests with HTTP 400 in src/index.ts and
 *     trigger deterministic fallback in src/agent.ts if Workers AI output fails validation.
 */

import { z } from "zod";

export const TargetTypeSchema = z.enum(["Domain", "IpAddress"]);
export type TargetType = z.infer<typeof TargetTypeSchema>;

export const SourceStatusSchema = z.enum([
  "ok",
  "not_found",
  "rate_limited",
  "timeout",
  "error",
]);
export type SourceStatus = z.infer<typeof SourceStatusSchema>;

export const SourceVerdictSchema = z.enum([
  "malicious",
  "suspicious",
  "clean",
  "unknown",
]);
export type SourceVerdict = z.infer<typeof SourceVerdictSchema>;

export const ComparisonVerdictSchema = z.enum([
  "malicious",
  "suspicious",
  "clean",
  "inconclusive",
]);
export type ComparisonVerdict = z.infer<typeof ComparisonVerdictSchema>;

export const AgreementCategorySchema = z.enum([
  "verdict",
  "reputation",
  "infrastructure",
  "threat_context",
]);

export const DiscrepancyCategorySchema = z.enum([
  "verdict_conflict",
  "false_positive_signal",
  "coverage_gap",
  "infrastructure_mismatch",
  "source_unavailable",
]);

export const DiscrepancySeveritySchema = z.enum(["low", "medium", "high"]);

export const ReportGenerationModeSchema = z.enum([
  "cloudflare-agent",
  "agent-fallback",
  "local-fallback",
]);
export type ReportGenerationMode = z.infer<typeof ReportGenerationModeSchema>;

export const VirusTotalInputSchema = z.object({
  provider: z.string().min(1).default("VirusTotal"),
  status: SourceStatusSchema,
  errorMessage: z.string().nullable().optional(),
  reputation: z.number().int().nullable().optional(),
  maliciousDetections: z.number().int().nullable().optional(),
  suspiciousDetections: z.number().int().nullable().optional(),
  harmlessDetections: z.number().int().nullable().optional(),
  undetectedDetections: z.number().int().nullable().optional(),
  domain: z
    .object({
      registrar: z.string().nullable().optional(),
      tld: z.string().nullable().optional(),
      creationDateUtc: z.string().nullable().optional(),
    })
    .nullable()
    .optional(),
  ip: z
    .object({
      country: z.string().nullable().optional(),
      asOwner: z.string().nullable().optional(),
      asn: z.number().int().nullable().optional(),
      network: z.string().nullable().optional(),
    })
    .nullable()
    .optional(),
  derivedVerdict: SourceVerdictSchema.optional(),
});
export type VirusTotalInput = z.infer<typeof VirusTotalInputSchema>;

export const OtxPulseInputSchema = z.object({
  id: z.string().default(""),
  name: z.string().default("Unnamed Pulse"),
  created: z.string().nullable().optional(),
  modified: z.string().nullable().optional(),
  adversary: z.string().nullable().optional(),
  malwareFamilies: z.array(z.string()).default([]),
  attackIds: z.array(z.string()).default([]),
  tags: z.array(z.string()).default([]),
  targetedCountries: z.array(z.string()).default([]),
});

export const OtxValidationFlagInputSchema = z.object({
  source: z.string().default(""),
  name: z.string().default(""),
  message: z.string().default(""),
});

export const OtxInputSchema = z.object({
  provider: z.string().min(1).default("AlienVault OTX"),
  status: SourceStatusSchema,
  errorMessage: z.string().nullable().optional(),
  indicatorType: z.string().optional(),
  pulseCount: z.number().int().min(0).default(0),
  reputation: z.number().int().nullable().optional(),
  countryCode: z.string().nullable().optional(),
  asn: z.string().nullable().optional(),
  derivedVerdict: SourceVerdictSchema.optional(),
  pulses: z.array(OtxPulseInputSchema).default([]),
  adversaries: z.array(z.string()).default([]),
  malwareFamilies: z.array(z.string()).default([]),
  attackIds: z.array(z.string()).default([]),
  tags: z.array(z.string()).default([]),
  validationFlags: z.array(OtxValidationFlagInputSchema).default([]),
});
export type OtxInput = z.infer<typeof OtxInputSchema>;

export const ComparisonRequestSchema = z.object({
  target: z.string().trim().min(1),
  targetType: TargetTypeSchema,
  source1: VirusTotalInputSchema,
  source2: OtxInputSchema,
});
export type ComparisonRequest = z.infer<typeof ComparisonRequestSchema>;

export const ComparisonAgreementSchema = z.object({
  category: AgreementCategorySchema,
  summary: z.string().min(1),
  evidence: z.array(z.string()),
});
export type ComparisonAgreement = z.infer<typeof ComparisonAgreementSchema>;

export const ComparisonDiscrepancySchema = z.object({
  category: DiscrepancyCategorySchema,
  severity: DiscrepancySeveritySchema,
  summary: z.string().min(1),
  source1Claim: z.string().min(1),
  source2Claim: z.string().min(1),
  resolutionNote: z.string().min(1),
});
export type ComparisonDiscrepancy = z.infer<typeof ComparisonDiscrepancySchema>;

export const MetadataValueSchema = z.union([
  z.string(),
  z.number(),
  z.boolean(),
  z.null(),
]);
export type MetadataValue = z.infer<typeof MetadataValueSchema>;

export const SourceSummarySchema = z.object({
  provider: z.string().min(1),
  status: SourceStatusSchema,
  verdict: SourceVerdictSchema,
  keySignals: z.array(z.string()),
  metadata: z.record(z.string(), MetadataValueSchema),
});
export type SourceSummary = z.infer<typeof SourceSummarySchema>;

export const ComparisonReportSchema = z.object({
  target: z.string().min(1),
  targetType: TargetTypeSchema,
  executiveSummary: z.string().min(1).max(1500),
  verdict: ComparisonVerdictSchema,
  confidenceScore: z.number().int().min(0).max(100),
  agreements: z.array(ComparisonAgreementSchema),
  discrepancies: z.array(ComparisonDiscrepancySchema),
  source1Summary: SourceSummarySchema,
  source2Summary: SourceSummarySchema,
  isPartial: z.boolean(),
  generationMode: ReportGenerationModeSchema.optional(),
  fallbackReason: z.string().nullable().optional(),
  generatedAt: z.string().min(1),
});
export type ComparisonReport = z.infer<typeof ComparisonReportSchema>;

export const AiSynthesisOutputSchema = z.object({
  executiveSummary: z.string().min(1).max(1500),
  verdict: ComparisonVerdictSchema,
  confidenceScore: z.number().int().min(0).max(100),
  agreements: z.array(ComparisonAgreementSchema).default([]),
  discrepancies: z.array(ComparisonDiscrepancySchema).default([]),
  source1KeySignals: z.array(z.string()).max(6).default([]),
  source2KeySignals: z.array(z.string()).max(6).default([]),
});
export type AiSynthesisOutput = z.infer<typeof AiSynthesisOutputSchema>;
