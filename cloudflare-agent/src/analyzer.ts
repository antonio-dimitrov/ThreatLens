/**
 * File: src/analyzer.ts
 * Purpose:
 *   Deterministic pre-comparison signal extractor computing objective agreements, conflicts,
 *   source summaries, and confidence ceilings before Workers AI runs.
 * Responsibilities:
 *   - Derives consistent SourceVerdict baselines for VirusTotal and AlienVault OTX.
 *   - Identifies source degradation (isPartial), verdict matches/conflicts, OTX benign/CDN
 *     whitelist false-positive clues, coverage gaps, and IP geolocation/ASN matches or mismatches.
 *   - Caps confidenceCeiling at 60 whenever either external provider is degraded.
 * Inputs / Outputs & Key Dependencies:
 *   - Input: validated ComparisonRequest; Output: PreAnalysis object consumed by src/agent.ts and src/fallback.ts.
 *   - Pure TypeScript logic with zero external I/O or network dependencies.
 * Failure / Fallback Behavior:
 *   - Safely handles missing/null metadata and degraded provider statuses without throwing.
 */

import type {
  ComparisonAgreement,
  ComparisonDiscrepancy,
  ComparisonRequest,
  ComparisonVerdict,
  MetadataValue,
  OtxInput,
  SourceStatus,
  SourceSummary,
  SourceVerdict,
  VirusTotalInput,
} from "./schemas.ts";

export interface PreAnalysis {
  isPartial: boolean;
  source1Degraded: boolean;
  source2Degraded: boolean;
  source1Verdict: SourceVerdict;
  source2Verdict: SourceVerdict;
  baselineVerdict: ComparisonVerdict;
  baselineConfidence: number;
  confidenceCeiling: number;
  agreements: ComparisonAgreement[];
  discrepancies: ComparisonDiscrepancy[];
  source1Summary: SourceSummary;
  source2Summary: SourceSummary;
}

const isDegradedStatus = (status: SourceStatus): boolean =>
  status === "timeout" || status === "rate_limited" || status === "error";

const extractNumericAsn = (asn: string | null | undefined): number | null => {
  if (!asn) return null;
  const match = /\d+/.exec(asn);
  if (!match) return null;
  const parsed = Number.parseInt(match[0], 10);
  return Number.isNaN(parsed) ? null : parsed;
};

const hasBenignValidation = (source2: OtxInput): boolean =>
  source2.validationFlags.some((flag) => {
    const text = `${flag.source} ${flag.name} ${flag.message}`.toLowerCase();
    return (
      text.includes("whitelist") ||
      text.includes("cdn") ||
      text.includes("akamai") ||
      text.includes("cloudflare") ||
      text.includes("alexa") ||
      text.includes("majestic") ||
      text.includes("false_positive") ||
      text.includes("known")
    );
  });

/** Derives a baseline verdict (malicious, suspicious, clean, unknown) from VirusTotal metrics. */
export function deriveVtVerdict(source1: VirusTotalInput): SourceVerdict {
  if (source1.derivedVerdict) {
    return source1.derivedVerdict;
  }
  if (source1.status !== "ok") {
    return source1.status === "not_found" ? "unknown" : "unknown";
  }
  const mal = source1.maliciousDetections ?? 0;
  const susp = source1.suspiciousDetections ?? 0;
  if (mal > 0) return "malicious";
  if (susp > 0) return "suspicious";
  return "clean";
}

/** Derives a baseline verdict from AlienVault OTX pulse count, attribution, and benign validation flags. */
export function deriveOtxVerdict(source2: OtxInput): SourceVerdict {
  if (source2.derivedVerdict) {
    return source2.derivedVerdict;
  }
  if (isDegradedStatus(source2.status)) {
    return "unknown";
  }
  if (source2.status === "not_found" || source2.pulseCount <= 0) {
    return "clean";
  }
  const benign = hasBenignValidation(source2);
  if (
    !benign &&
    (source2.pulseCount >= 5 ||
      source2.malwareFamilies.length > 0 ||
      source2.adversaries.length > 0)
  ) {
    return "malicious";
  }
  return "suspicious";
}

function buildSource1Summary(
  source1: VirusTotalInput,
  verdict: SourceVerdict
): SourceSummary {
  const keySignals: string[] = [];
  const metadata: Record<string, MetadataValue> = {};

  if (source1.status === "ok") {
    const mal = source1.maliciousDetections ?? 0;
    const susp = source1.suspiciousDetections ?? 0;
    const harmless = source1.harmlessDetections ?? 0;
    const undetected = source1.undetectedDetections ?? 0;

    keySignals.push(
      `${mal} malicious / ${susp} suspicious / ${harmless} harmless / ${undetected} undetected detections`
    );

    if (source1.reputation !== null && source1.reputation !== undefined) {
      keySignals.push(`Reputation score: ${source1.reputation}`);
      metadata["reputation"] = source1.reputation;
    }

    metadata["maliciousDetections"] = mal;
    metadata["suspiciousDetections"] = susp;
    metadata["harmlessDetections"] = harmless;

    if (source1.ip) {
      const ipParts = [
        source1.ip.asOwner ? `AS Owner: ${source1.ip.asOwner}` : null,
        source1.ip.asn ? `AS${source1.ip.asn}` : null,
        source1.ip.country ? `Country: ${source1.ip.country}` : null,
      ].filter((part): part is string => part !== null);

      if (ipParts.length > 0) {
        keySignals.push(ipParts.join(" • "));
      }
      if (source1.ip.country) metadata["country"] = source1.ip.country;
      if (source1.ip.asn !== null && source1.ip.asn !== undefined) {
        metadata["asn"] = source1.ip.asn;
      }
      if (source1.ip.network) metadata["network"] = source1.ip.network;
    }

    if (source1.domain) {
      const domParts = [
        source1.domain.registrar ? `Registrar: ${source1.domain.registrar}` : null,
        source1.domain.tld ? `TLD: .${source1.domain.tld}` : null,
      ].filter((part): part is string => part !== null);

      if (domParts.length > 0) {
        keySignals.push(domParts.join(" • "));
      }
      if (source1.domain.registrar) metadata["registrar"] = source1.domain.registrar;
      if (source1.domain.tld) metadata["tld"] = source1.domain.tld;
    }
  } else {
    keySignals.push(
      source1.errorMessage ?? `VirusTotal returned status '${source1.status}'.`
    );
  }

  return {
    provider: source1.provider || "VirusTotal",
    status: source1.status,
    verdict,
    keySignals,
    metadata,
  };
}

function buildSource2Summary(
  source2: OtxInput,
  verdict: SourceVerdict
): SourceSummary {
  const keySignals: string[] = [];
  const metadata: Record<string, MetadataValue> = {};

  if (source2.status === "ok") {
    keySignals.push(
      source2.pulseCount === 0
        ? "0 community threat pulses referencing this indicator"
        : `Referenced in ${source2.pulseCount} community threat pulse${source2.pulseCount === 1 ? "" : "s"}`
    );
    metadata["pulseCount"] = source2.pulseCount;

    if (source2.malwareFamilies.length > 0) {
      keySignals.push(
        `Malware families: ${source2.malwareFamilies.slice(0, 5).join(", ")}`
      );
    }

    if (source2.adversaries.length > 0) {
      keySignals.push(
        `Attributed adversaries: ${source2.adversaries.slice(0, 4).join(", ")}`
      );
    }

    if (source2.attackIds.length > 0) {
      keySignals.push(
        `MITRE ATT&CK IDs: ${source2.attackIds.slice(0, 6).join(", ")}`
      );
    }

    if (source2.tags.length > 0) {
      keySignals.push(`Top tags: ${source2.tags.slice(0, 6).join(", ")}`);
    }

    if (source2.validationFlags.length > 0) {
      const names = source2.validationFlags
        .map((v) => v.name || v.source)
        .filter(Boolean)
        .slice(0, 3);
      keySignals.push(`Validation flags: ${names.join(", ")}`);
      metadata["hasValidationFlags"] = true;
    }

    if (source2.countryCode) metadata["countryCode"] = source2.countryCode;
    if (source2.asn) metadata["asn"] = source2.asn;
    if (source2.reputation !== null && source2.reputation !== undefined) {
      metadata["reputation"] = source2.reputation;
    }
  } else if (source2.status === "not_found") {
    keySignals.push("No AlienVault OTX record or threat pulses indexed for this target.");
    metadata["pulseCount"] = 0;
  } else {
    keySignals.push(
      source2.errorMessage ?? `AlienVault OTX returned status '${source2.status}'.`
    );
  }

  return {
    provider: source2.provider || "AlienVault OTX",
    status: source2.status,
    verdict,
    keySignals,
    metadata,
  };
}

/**
 * Computes deterministic cross-source agreements, discrepancies, summaries, and confidence bounds.
 */
export function runPreAnalysis(request: ComparisonRequest): PreAnalysis {
  const { source1, source2 } = request;
  const source1Degraded = isDegradedStatus(source1.status) || source1.status === "not_found";
  const source2Degraded = isDegradedStatus(source2.status);
  const isPartial = source1Degraded || source2Degraded;

  const source1Verdict = deriveVtVerdict(source1);
  const source2Verdict = deriveOtxVerdict(source2);
  const source1Summary = buildSource1Summary(source1, source1Verdict);
  const source2Summary = buildSource2Summary(source2, source2Verdict);

  const agreements: ComparisonAgreement[] = [];
  const discrepancies: ComparisonDiscrepancy[] = [];

  if (source1Degraded) {
    discrepancies.push({
      category: "source_unavailable",
      severity: "high",
      summary: `VirusTotal data is unavailable (${source1.status}); assessment relies on AlienVault OTX.`,
      source1Claim:
        source1.errorMessage ?? `VirusTotal returned '${source1.status}'.`,
      source2Claim: `AlienVault OTX status is '${source2.status}' with verdict '${source2Verdict}'.`,
      resolutionNote:
        "Re-run comparison later once VirusTotal responds to confirm multi-vendor consensus.",
    });
  }

  if (source2Degraded) {
    discrepancies.push({
      category: "source_unavailable",
      severity: "medium",
      summary: `AlienVault OTX data is unavailable (${source2.status}); assessment relies on VirusTotal.`,
      source1Claim: `VirusTotal status is '${source1.status}' with verdict '${source1Verdict}'.`,
      source2Claim:
        source2.errorMessage ?? `AlienVault OTX returned '${source2.status}'.`,
      resolutionNote:
        "Re-run comparison when AlienVault OTX is reachable to cross-check pulse and campaign context.",
    });
  }

  if (!source1Degraded && !source2Degraded) {
    if (source1Verdict === source2Verdict && source1Verdict !== "unknown") {
      agreements.push({
        category: "verdict",
        summary: `Both VirusTotal and AlienVault OTX assess ${request.target} as ${source1Verdict}.`,
        evidence: [
          `VirusTotal: ${source1.maliciousDetections ?? 0} malicious, ${source1.suspiciousDetections ?? 0} suspicious detections`,
          `AlienVault OTX: ${source2.pulseCount} threat pulse${source2.pulseCount === 1 ? "" : "s"}`,
        ],
      });
    } else if (
      (source1Verdict === "malicious" || source1Verdict === "suspicious") &&
      source2Verdict === "clean"
    ) {
      discrepancies.push({
        category: "coverage_gap",
        severity: source1Verdict === "malicious" ? "high" : "medium",
        summary:
          "VirusTotal flags detections while AlienVault OTX has no threat pulses for this target.",
        source1Claim: `VirusTotal reports ${source1.maliciousDetections ?? 0} malicious and ${source1.suspiciousDetections ?? 0} suspicious detections.`,
        source2Claim:
          source2.status === "not_found"
            ? "AlienVault OTX has no indexed record for this indicator."
            : "AlienVault OTX reports 0 community threat pulses.",
        resolutionNote:
          "May represent a newly detected indicator not yet published to OTX pulses, or isolated AV vendor false positives; verify with internal telemetry.",
      });
    } else if (
      source1Verdict === "clean" &&
      (source2Verdict === "malicious" || source2Verdict === "suspicious")
    ) {
      const benign = hasBenignValidation(source2);
      discrepancies.push({
        category: benign ? "false_positive_signal" : "verdict_conflict",
        severity: benign ? "low" : "high",
        summary: benign
          ? "AlienVault OTX lists pulses for this target, but also includes benign/CDN validation flags while VirusTotal reports 0 detections."
          : "AlienVault OTX links this target to community threat pulses while VirusTotal reports 0 malicious detections.",
        source1Claim: `VirusTotal reports 0 malicious detections (${source1.harmlessDetections ?? 0} harmless).`,
        source2Claim: `AlienVault OTX references ${source2.pulseCount} threat pulse(s)${
          source2.tags.length > 0 ? ` tagged: ${source2.tags.slice(0, 4).join(", ")}` : ""
        }.`,
        resolutionNote: benign
          ? "Likely shared CDN or high-traffic infrastructure; do not block solely on broad community pulses."
          : "Investigate linked OTX pulses for early-stage C2 or phishing activity not yet flagged by AV engines.",
      });
    } else if (source1Verdict !== source2Verdict) {
      discrepancies.push({
        category: "verdict_conflict",
        severity: "medium",
        summary: `Sources differ in severity: VirusTotal rates the target '${source1Verdict}' while AlienVault OTX rates it '${source2Verdict}'.`,
        source1Claim: `VirusTotal: ${source1.maliciousDetections ?? 0} malicious, ${source1.suspiciousDetections ?? 0} suspicious.`,
        source2Claim: `AlienVault OTX: ${source2.pulseCount} pulse(s), derived verdict '${source2Verdict}'.`,
        resolutionNote:
          "Review both vendor detections and pulse recency/context to judge operational impact.",
      });
    }

    if (
      (source1Verdict === "malicious" || source1Verdict === "suspicious") &&
      hasBenignValidation(source2)
    ) {
      discrepancies.push({
        category: "false_positive_signal",
        severity: "medium",
        summary:
          "AlienVault OTX flags known-benign or shared-infrastructure validation markers despite VirusTotal detections.",
        source1Claim: `VirusTotal reports ${source1.maliciousDetections ?? 0} malicious / ${source1.suspiciousDetections ?? 0} suspicious flags.`,
        source2Claim: `OTX validation flags: ${source2.validationFlags
          .map((v) => v.name || v.message)
          .filter(Boolean)
          .slice(0, 3)
          .join("; ")}.`,
        resolutionNote:
          "Treat broad IP/domain blocks with caution; verify specific URLs, hosts, or paths before blocking.",
      });
    }

    if (request.targetType === "IpAddress" && source1.ip) {
      const vtCountry = source1.ip.country?.trim().toUpperCase() ?? null;
      const otxCountry = source2.countryCode?.trim().toUpperCase() ?? null;
      const vtAsn = source1.ip.asn ?? null;
      const otxAsn = extractNumericAsn(source2.asn);

      if (vtCountry && otxCountry && vtCountry === otxCountry) {
        const infraEvidence = [`Country: ${vtCountry}`];
        if (vtAsn !== null && otxAsn !== null && vtAsn === otxAsn) {
          infraEvidence.push(`ASN: AS${vtAsn}`);
        }
        agreements.push({
          category: "infrastructure",
          summary: `Both sources agree on IP geolocation${
            vtAsn !== null && otxAsn !== null && vtAsn === otxAsn
              ? " and ASN ownership"
              : ""
          }.`,
          evidence: infraEvidence,
        });
      } else if (vtCountry && otxCountry && vtCountry !== otxCountry) {
        discrepancies.push({
          category: "infrastructure_mismatch",
          severity: "low",
          summary: "Geolocation country codes differ between VirusTotal and AlienVault OTX.",
          source1Claim: `VirusTotal reports country '${vtCountry}'.`,
          source2Claim: `AlienVault OTX reports country '${otxCountry}'.`,
          resolutionNote:
            "Common for anycast or recently reallocated IP blocks; rely on WHOIS/RIR allocation records if geo-fencing.",
        });
      }

      if (vtAsn !== null && otxAsn !== null && vtAsn !== otxAsn) {
        discrepancies.push({
          category: "infrastructure_mismatch",
          severity: "low",
          summary: "ASN numbers differ between VirusTotal and AlienVault OTX.",
          source1Claim: `VirusTotal reports AS${vtAsn}.`,
          source2Claim: `AlienVault OTX reports AS${otxAsn}.`,
          resolutionNote:
            "IP prefix may have changed BGP announcements recently; check current routing tables.",
        });
      }
    }
  }

  let baselineVerdict: ComparisonVerdict = "inconclusive";
  let baselineConfidence = 50;
  const confidenceCeiling = isPartial ? 60 : 95;

  if (source1Degraded && source2Degraded) {
    baselineVerdict = "inconclusive";
    baselineConfidence = 10;
  } else if (source1Degraded) {
    baselineVerdict = source2Verdict === "unknown" ? "inconclusive" : source2Verdict;
    baselineConfidence = 48;
  } else if (source2Degraded) {
    baselineVerdict = source1Verdict === "unknown" ? "inconclusive" : source1Verdict;
    baselineConfidence = 52;
  } else if (source1Verdict === source2Verdict) {
    baselineVerdict = source1Verdict === "unknown" ? "inconclusive" : source1Verdict;
    baselineConfidence = source1Verdict === "malicious" ? 88 : source1Verdict === "clean" ? 84 : 74;
  } else if (source1Verdict === "malicious" || source2Verdict === "malicious") {
    baselineVerdict =
      source1Verdict === "clean" && hasBenignValidation(source2)
        ? "suspicious"
        : "malicious";
    baselineConfidence = 64;
  } else if (source1Verdict === "suspicious" || source2Verdict === "suspicious") {
    baselineVerdict = "suspicious";
    baselineConfidence = 62;
  } else {
    baselineVerdict = "inconclusive";
    baselineConfidence = 45;
  }

  baselineConfidence = Math.min(baselineConfidence, confidenceCeiling);

  return {
    isPartial,
    source1Degraded,
    source2Degraded,
    source1Verdict,
    source2Verdict,
    baselineVerdict,
    baselineConfidence,
    confidenceCeiling,
    agreements,
    discrepancies,
    source1Summary,
    source2Summary,
  };
}
