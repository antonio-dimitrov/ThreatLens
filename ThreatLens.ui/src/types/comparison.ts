export type SourceStatus = 'ok' | 'not_found' | 'rate_limited' | 'timeout' | 'error';
export type SourceVerdict = 'malicious' | 'suspicious' | 'clean' | 'unknown';
export type ComparisonVerdict = 'malicious' | 'suspicious' | 'clean' | 'inconclusive';
export type DiscrepancySeverity = 'low' | 'medium' | 'high';
export type ReportGenerationMode = 'cloudflare-agent' | 'agent-fallback' | 'local-fallback';

export interface OtxPulseSummaryDto {
  id: string;
  name: string;
  created?: string | null;
  modified?: string | null;
  adversary?: string | null;
  malwareFamilies: string[];
  attackIds: string[];
  tags: string[];
  targetedCountries: string[];
}

export interface OtxValidationFlagDto {
  source: string;
  name: string;
  message: string;
}

export interface OtxScanDto {
  status: SourceStatus;
  errorMessage?: string | null;
  indicatorType: string;
  pulseCount: number;
  reputation?: number | null;
  countryCode?: string | null;
  asn?: string | null;
  derivedVerdict: SourceVerdict;
  pulses: OtxPulseSummaryDto[];
  adversaries: string[];
  malwareFamilies: string[];
  attackIds: string[];
  tags: string[];
  validationFlags: OtxValidationFlagDto[];
  retrievedAtUtc: string;
}

export interface ComparisonAgreementDto {
  category: 'verdict' | 'reputation' | 'infrastructure' | 'threat_context' | string;
  summary: string;
  evidence: string[];
}

export interface ComparisonDiscrepancyDto {
  category:
    | 'verdict_conflict'
    | 'false_positive_signal'
    | 'coverage_gap'
    | 'infrastructure_mismatch'
    | 'source_unavailable'
    | string;
  severity: DiscrepancySeverity;
  summary: string;
  source1Claim: string;
  source2Claim: string;
  resolutionNote: string;
}

export type MetadataValue = string | number | boolean | null;

export interface SourceSummaryDto {
  provider: string;
  status: SourceStatus;
  verdict: SourceVerdict;
  keySignals: string[];
  metadata: Record<string, MetadataValue>;
}

export interface ComparisonReportDto {
  target: string;
  targetType: 'Domain' | 'IpAddress' | string;
  executiveSummary: string;
  verdict: ComparisonVerdict;
  confidenceScore: number;
  agreements: ComparisonAgreementDto[];
  discrepancies: ComparisonDiscrepancyDto[];
  source1Summary: SourceSummaryDto;
  source2Summary: SourceSummaryDto;
  isPartial: boolean;
  generationMode?: ReportGenerationMode | string;
  fallbackReason?: string | null;
  generatedAt: string;
}
