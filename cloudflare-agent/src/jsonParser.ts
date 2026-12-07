/**
 * File: src/jsonParser.ts
 * Purpose:
 *   Safe JSON extraction, light normalization, and strict Zod validation pipeline for raw
 *   Cloudflare Workers AI text responses.
 * Responsibilities:
 *   - Strips markdown code fences and extracts the outermost JSON object if the LLM emits
 *     preamble or postamble text.
 *   - Normalizes harmless LLM formatting deviations (enum casing, float confidenceScore,
 *     missing empty arrays, overly long strings) without altering factual meaning.
 *   - Validates the normalized object against AiSynthesisOutputSchema and returns rich
 *     diagnostic details on failure so logs are never opaque.
 * Inputs / Outputs & Key Dependencies:
 *   - Input: raw LLM text string; Output: discriminated union ParseAiSynthesisResult.
 *   - Depends on zod and AiSynthesisOutputSchema from src/schemas.ts; invoked by src/agent.ts.
 * Failure / Fallback Behavior:
 *   - Never throws; returns { ok: false, error, rawSnippet } so ComparisonAgent can log the
 *     exact cause and gracefully fall back to buildDeterministicReport.
 */

import { z } from "zod";
import { AiSynthesisOutputSchema, type AiSynthesisOutput } from "./schemas.ts";

export type ParseAiSynthesisResult =
  | { ok: true; data: AiSynthesisOutput }
  | { ok: false; error: string; rawSnippet: string };

const VALID_VERDICTS = new Set(["malicious", "suspicious", "clean", "inconclusive"]);
const VALID_AGREEMENT_CATEGORIES = new Set([
  "verdict",
  "reputation",
  "infrastructure",
  "threat_context",
]);
const VALID_DISCREPANCY_CATEGORIES = new Set([
  "verdict_conflict",
  "false_positive_signal",
  "coverage_gap",
  "infrastructure_mismatch",
  "source_unavailable",
]);
const VALID_SEVERITIES = new Set(["low", "medium", "high"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asTrimmedString(value: unknown, maxLength?: number): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  return maxLength !== undefined && trimmed.length > maxLength
    ? trimmed.slice(0, maxLength)
    : trimmed;
}

function asStringArray(value: unknown, maxItems: number): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    const str = asTrimmedString(item, 400);
    if (str) out.push(str);
    if (out.length >= maxItems) break;
  }
  return out;
}

function normalizeEnum(
  value: unknown,
  allowed: ReadonlySet<string>,
  fallback?: string
): string | undefined {
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase().replace(/[\s-]+/g, "_");
    if (allowed.has(normalized)) return normalized;
  }
  return fallback;
}

/**
 * Strips optional markdown code fences and extracts the outermost JSON object `{ ... }`.
 */
export function extractJsonObjectText(rawText: string): string | null {
  const trimmed = rawText.trim();
  if (!trimmed) return null;

  // Strip ```json ... ``` or ``` ... ``` wrapper if present
  const fenceMatch = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
  const candidate = fenceMatch?.[1]?.trim() ?? trimmed;

  const firstBrace = candidate.indexOf("{");
  if (firstBrace === -1) return null;

  // Walk string-aware braces to find the matching closing brace
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = firstBrace; i < candidate.length; i++) {
    const ch = candidate[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
    } else if (ch === "{") {
      depth++;
    } else if (ch === "}") {
      depth--;
      if (depth === 0) {
        return candidate.slice(firstBrace, i + 1);
      }
    }
  }

  return null;
}

function normalizeCandidateObject(raw: Record<string, unknown>): Record<string, unknown> {
  const rawScore = raw["confidenceScore"];
  let normalizedScore: number | undefined;
  if (typeof rawScore === "number" && Number.isFinite(rawScore)) {
    normalizedScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  } else if (typeof rawScore === "string") {
    const parsedNum = Number(rawScore.trim().replace(/%$/, ""));
    if (Number.isFinite(parsedNum)) {
      normalizedScore = Math.max(0, Math.min(100, Math.round(parsedNum)));
    }
  }

  const agreements = Array.isArray(raw["agreements"])
    ? raw["agreements"]
        .filter(isRecord)
        .map((item) => ({
          category: normalizeEnum(
            item["category"],
            VALID_AGREEMENT_CATEGORIES,
            "threat_context"
          ),
          summary: asTrimmedString(item["summary"], 500),
          evidence: asStringArray(item["evidence"], 8),
        }))
        .filter((item) => Boolean(item.summary))
    : [];

  const discrepancies = Array.isArray(raw["discrepancies"])
    ? raw["discrepancies"]
        .filter(isRecord)
        .map((item) => ({
          category: normalizeEnum(
            item["category"],
            VALID_DISCREPANCY_CATEGORIES,
            "verdict_conflict"
          ),
          severity: normalizeEnum(item["severity"], VALID_SEVERITIES, "medium"),
          summary: asTrimmedString(item["summary"], 500),
          source1Claim: asTrimmedString(item["source1Claim"], 400),
          source2Claim: asTrimmedString(item["source2Claim"], 400),
          resolutionNote: asTrimmedString(item["resolutionNote"], 400),
        }))
        .filter(
          (item) =>
            Boolean(item.summary) &&
            Boolean(item.source1Claim) &&
            Boolean(item.source2Claim) &&
            Boolean(item.resolutionNote)
        )
    : [];

  return {
    executiveSummary: asTrimmedString(raw["executiveSummary"], 1500),
    verdict: normalizeEnum(raw["verdict"], VALID_VERDICTS),
    confidenceScore: normalizedScore,
    agreements,
    discrepancies,
    source1KeySignals: asStringArray(raw["source1KeySignals"], 6),
    source2KeySignals: asStringArray(raw["source2KeySignals"], 6),
  };
}

/**
 * Extracts, normalizes, and strictly validates Workers AI output against AiSynthesisOutputSchema.
 */
export function extractAndValidateAiSynthesis(rawText: string): ParseAiSynthesisResult {
  const rawSnippet = rawText.trim().slice(0, 400);
  const extracted = extractJsonObjectText(rawText);

  if (!extracted) {
    return {
      ok: false,
      error: "No complete JSON object found in Workers AI response (possible truncation or non-JSON text).",
      rawSnippet,
    };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(extracted);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : "Invalid JSON syntax";
    return {
      ok: false,
      error: `JSON.parse failed: ${msg}`,
      rawSnippet,
    };
  }

  if (!isRecord(parsedJson)) {
    return {
      ok: false,
      error: "Parsed JSON root is not an object.",
      rawSnippet,
    };
  }

  const normalized = normalizeCandidateObject(parsedJson);
  const validated = AiSynthesisOutputSchema.safeParse(normalized);

  if (!validated.success) {
    return {
      ok: false,
      error: `Schema validation failed: ${JSON.stringify(z.flattenError(validated.error))}`,
      rawSnippet,
    };
  }

  return {
    ok: true,
    data: validated.data,
  };
}
