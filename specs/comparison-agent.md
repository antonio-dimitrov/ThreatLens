# Specification: Multi-Source Threat Intelligence Comparison Agent

**Status:** Draft Specification  
**Workspace:** `E:\dotNET projects`  
**Scope:** `ThreatLens.Api` (`.NET 10` + EF Core / MS SQL Server), `cloudflare-agent` (Cloudflare Workers + Agents SDK + Workers AI), `ThreatLens.ui` (React 19 + TypeScript + Tailwind CSS v4)  
**Guardrails:** Must adhere to root `AGENTS.md` (preserve existing scan endpoints & UI behavior, never hardcode secrets, keep TypeScript strict, isolate Cloudflare Agent code in `cloudflare-agent/`).

---

## Architecture Overview

ThreatLens currently queries **API #1 (VirusTotal v3)** and persists results in SQL Server (`Scans`, `DomainScans`, `IpScans`). This specification adds:

1. **API #2 (AlienVault OTX v1)** for community threat-pulse, campaign, malware, MITRE ATT&CK, and whitelist validation intelligence across domains and IPs.
2. **MS SQL Server Persistence (EF Core)** via a non-breaking additive migration adding `OtxScans` and `ScanComparisonReports` linked 1:1 to `Scans`, so viewing historical scans returns all saved data without re-calling external APIs or Workers AI.
3. **Standalone Cloudflare Agent (`cloudflare-agent/`)** using `agents` + `agents/models/ai-sdk` (`createAI`) + AI SDK `generateText` with structured output to compare API #1 and API #2 and return a validated JSON comparison report.
4. **Shared API & React + Tailwind CSS Contract** that preserves all existing endpoints and UI workflows while displaying saved multi-source comparison reports alongside individual source details.

```mermaid
flowchart LR
    UI["ThreatLens.ui<br/>(DashboardPage, ScanDetailsPage, AdminPage)"]
    API["ThreatLens.Api<br/>ComparisonService"]
    VT["API #1: VirusTotal v3<br/>(VirusTotalService)"]
    OTX["API #2: AlienVault OTX v1<br/>(OtxService)"]
    AGENT["cloudflare-agent<br/>ComparisonAgent (Durable Object)<br/>createAI + generateText"]
    DB[("MS SQL Server (ThreadLensDB)<br/>Scans, DomainScans, IpScans,<br/>OtxScans, ScanComparisonReports")]

    UI -->|POST /api/scans/compare<br/>or POST /api/scans/{id}/compare| API
    API -->|Parallel lookup| VT
    API -->|Parallel lookup| OTX
    API -->|POST /api/compare<br/>Normalized VT + OTX| AGENT
    AGENT -->|Validated ComparisonReport JSON| API
    API -->|Atomic EF Core Save| DB
    API -->|ScanDetailDto + otx + comparisonReport| UI

    UI -.->|GET /api/scans/{id}<br/>History Read Only| API
    API -.->|Include OtxScan & ComparisonReport<br/>No external API or AI calls| DB
```

---

## 1. Second External API Integration

### 1.1 Service & Endpoint Purpose
- **Service:** **AlienVault OTX (LevelBlue Open Threat Exchange) API v1**
- **Base URL:** `https://otx.alienvault.com/api/v1/`
- **Why OTX complements VirusTotal v3:**
  - VirusTotal provides multi-vendor AV/blocklist detection consensus and WHOIS/ASN metadata.
  - AlienVault OTX provides community threat-intelligence **Pulses**, active campaign names, malware family links, threat actor (`adversary`) tags, MITRE ATT&CK IDs, and benign/CDN whitelist `validation[]` flags—producing high-contrast agreements and discrepancies (e.g., 0 VT flags yet cited in recent C2 pulses, or VT flags on a shared CDN that OTX marks as whitelisted).
- **Authentication:** Per-request header `X-OTX-API-KEY` read from `IConfiguration["AlienVaultOtx:ApiKey"]` (stored in .NET User Secrets or environment variables; never in `appsettings.json`).
- **HTTP Client Registration:** Typed `HttpClient` (`OtxService`) registered in `ServiceCollectionExtensions.AddApplicationServices` with `BaseAddress = https://otx.alienvault.com/api/v1/` and `Timeout = TimeSpan.FromSeconds(10)`.

### 1.2 Target Input & Endpoint Routing
Reuses `TargetValidator.GetTargetType(target)` (`TargetType.Domain` or `TargetType.IpAddress`). For IP addresses, `IPAddress.TryParse` inspects `AddressFamily` (`InterNetwork` -> `IPv4`, `InterNetworkV6` -> `IPv6`), with `Uri.EscapeDataString(normalizedTarget)`:

| ThreatLens Target | OTX Indicator Type | Endpoint Path |
| --- | --- | --- |
| `Domain` | `domain` | `indicators/domain/{domain}/general` |
| `IpAddress` (IPv4) | `IPv4` | `indicators/IPv4/{ip}/general` |
| `IpAddress` (IPv6) | `IPv6` | `indicators/IPv6/{ip}/general` |

### 1.3 Normalized Fields Extracted from API #2 (`OtxNormalizedData`)
Deserialized via `ThreatLens.Api/Models/Otx/*` (`[JsonPropertyName]`) into a strict normalized model before persistence and agent handoff:

| Field | Type | OTX JSON Source | Comparison Role |
| --- | --- | --- | --- |
| `status` | `"ok" \| "not_found" \| "rate_limited" \| "timeout" \| "error"` | HTTP / client outcome | Drives partial-result handling & confidence |
| `errorMessage` | `string?` | Safe mapped message | Surfaced in `source2Summary` without leaking internals |
| `indicator` | `string` | `indicator` / input target | Canonical indicator string |
| `indicatorType` | `"domain" \| "IPv4" \| "IPv6"` | Derived from target | Confirms lookup class |
| `pulseCount` | `int` | `pulse_info.count` | Core community threat-sighting volume |
| `pulses` | `OtxPulseSummary[]` *(top 10 most recent)* | `pulse_info.pulses[]` (`id`, `name`, `created`, `modified`, `adversary`, `malware_families`, `attack_ids`, `tags`, `targeted_countries`) | Campaign titles, recency & context |
| `adversaries` | `string[]` *(deduped)* | Aggregated `pulses[].adversary` | Threat actor attribution |
| `malwareFamilies` | `string[]` *(deduped)* | Aggregated `pulses[].malware_families` | Linked malware families |
| `attackIds` | `string[]` *(deduped)* | Aggregated `pulses[].attack_ids` | MITRE ATT&CK technique IDs |
| `tags` | `string[]` *(deduped, max 15)* | Aggregated `pulses[].tags` | Threat categories (phishing, C2, scanner, Tor, etc.) |
| `validationFlags` | `OtxValidationFlag[]` | `validation[]` (`source`, `name`, `message`) | Whitelist/CDN/Alexa signals explaining false positives |
| `reputation` | `int?` | `reputation` *(when present)* | OTX reputation score (IP indicators) |
| `countryCode` | `string?` | `country_code` | Cross-check with VT `IpScan.Country` |
| `asn` | `string?` | `asn` | Cross-check with VT `IpScan.Asn` / `AsOwner` |
| `derivedVerdict` | `"malicious" \| "suspicious" \| "clean" \| "unknown"` | Deterministic ruleset | Baseline verdict input to comparison agent |
| `retrievedAtUtc` | `DateTime` | `DateTime.UtcNow` | Timestamp for saved record |

**Deterministic `derivedVerdict` baseline for OTX:**
- `status` in `{"timeout", "rate_limited", "error"}` -> `"unknown"`
- `status == "not_found"` or `pulseCount == 0` -> `"clean"`
- `pulseCount >= 5` (without benign/whitelist override) OR `pulseCount >= 1` with explicit `malwareFamilies` / `adversaries` (without whitelist override) -> `"malicious"`
- `pulseCount >= 1` with whitelist/CDN `validationFlags` or low-severity tags only -> `"suspicious"`

### 1.4 Graceful Fallback & Partial-Result Behavior (API #1 or API #2 Failures)

During multi-source comparison (`POST /api/scans/compare`), `ThreatLens.Api` executes **API #1 (VirusTotal)** and **API #2 (AlienVault OTX)** concurrently with independent exception handling so a single provider outage degrades gracefully rather than failing the whole scan:

| Scenario | Behavior | Persisted State | Comparison Report Impact |
| --- | --- | --- | --- |
| **Both API #1 & API #2 succeed** | Normal full comparison | `Scan` + `DomainScan`/`IpScan` + `OtxScan` (`status: "ok"`) + `ScanComparisonReport` (`IsPartial: false`) | Full cross-source report with normal confidence (`0–100`) |
| **API #1 (VT) succeeds; API #2 (OTX) fails/times out (`429`, `5xx`, >10s, network, missing key)** | Catch `OtxException` -> build degraded `OtxNormalizedData` (`status: "timeout" \| "rate_limited" \| "error"`) -> still call Cloudflare Agent | `Scan` + `DomainScan`/`IpScan` + `OtxScan` (`status != "ok"`, `ErrorMessage` saved) + `ScanComparisonReport` (`IsPartial: true`) | Report notes OTX unavailability in `discrepancies` (`source_unavailable`), bases verdict on VT, caps `confidenceScore <= 60` |
| **API #1 (VT) succeeds; API #2 (OTX) returns `404`** | Map to `status: "not_found"`, `pulseCount: 0` -> call Cloudflare Agent | `OtxScan` (`status: "not_found"`) + `ScanComparisonReport` (`IsPartial: false`) | Treated as absence of OTX sightings (useful coverage-gap contrast, not a service outage) |
| **API #1 (VT) fails/times out (`422`/`429`/`502`/`504`); API #2 (OTX) succeeds** | Catch `VirusTotalException` -> leave nullable VT columns on `Scan` as `null`, build degraded `source1` (`status: "timeout" \| "rate_limited" \| "not_found" \| "error"`) -> still call Cloudflare Agent | `Scan` (nullable VT fields `null`) + `OtxScan` (`status: "ok"`) + `ScanComparisonReport` (`IsPartial: true`) | Report notes VT unavailability in `discrepancies` (`source_unavailable`), bases verdict on OTX, caps `confidenceScore <= 60` |
| **Both API #1 and API #2 fail hard** | Do **not** persist an empty scan; return `502` or `504` `ProblemDetails` via `GlobalExceptionHandler` | Nothing persisted | User sees clear error banner and can retry |
| **Cloudflare Agent fails/times out (>30s)** | Still persist `Scan` (+ `DomainScan`/`IpScan`) and `OtxScan` in SQL Server (so API quota isn't wasted); return `502`/`504` `ProblemDetails` (or let user click **Generate Comparison** on the saved scan via `POST /api/scans/{id}/compare`) | `Scan` + `OtxScan` saved; `ScanComparisonReport` remains `null` until retried | Existing scan & OTX data remain viewable; user can retry comparison without re-querying VT |

> **Preservation Guarantee:** Existing single-API `POST /api/scans` retains its exact current VirusTotal-only error behavior (`422` / `429` / `502` / `504` via `VirusTotalException` -> `GlobalExceptionHandler`).

---

## 2. MS SQL Server Persistence (EF Core in `ThreatLens.Api`)

### 2.1 Existing Schema (Preserved Unchanged)
From `ThreatLensContext.cs` and `Migrations/20261103203305_ScanStructure.cs` (`ThreadLensDB`):
- `Scans` — PK `Id` (`int` Identity), `Target` (`nvarchar(max)`), `TargetType` (`nvarchar(20)`), `UserId` (`nvarchar(450)`, FK -> `AspNetUsers.Id` Cascade), `CreatedAtUtc` (`datetime2`), nullable VT fields (`Reputation`, `MaliciousDetections`, `SuspiciousDetections`, `HarmlessDetections`, `UndetectedDetections`), composite index `IX_Scans_UserId_CreatedAtUtc`.
- `DomainScans` — Shared PK `ScanId` (`int`, FK -> `Scans.Id` Cascade), `Registrar`, `Tld`, `CreationDateUtc`.
- `IpScans` — Shared PK `ScanId` (`int`, FK -> `Scans.Id` Cascade), `Country`, `AsOwner`, `Asn`, `Network`.

**Zero columns or constraints are altered or dropped on `Scans`, `DomainScans`, or `IpScans`.** All historical records remain 100% valid with `OtxScan = null` and `ComparisonReport = null`.

### 2.2 New Entities & Tables (1:1 Shared PK Pattern)
Following the exact shared-primary-key 1:1 pattern used by `DomainScan` and `IpScan`, a single additive EF Core migration (`AddOtxAndComparisonReportTables`) creates two new tables linked to `Scans.Id` with `DeleteBehavior.Cascade`:

#### Entity A: `OtxScan` -> Table `OtxScans`
Stores normalized scalar columns for querying/filtering plus structured JSON and optional raw JSON from AlienVault OTX:

```csharp
public class OtxScan
{
    public int ScanId { get; set; }
    public Scan Scan { get; set; } = null!;

    public string Status { get; set; } = string.Empty;          // nvarchar(32): ok|not_found|rate_limited|timeout|error
    public string? ErrorMessage { get; set; }                   // nvarchar(500)
    public string IndicatorType { get; set; } = string.Empty;   // nvarchar(16): domain|IPv4|IPv6
    public int PulseCount { get; set; }                         // int
    public int? Reputation { get; set; }                        // int?
    public string? CountryCode { get; set; }                    // nvarchar(16)
    public string? Asn { get; set; }                            // nvarchar(64)
    public string DerivedVerdict { get; set; } = string.Empty;  // nvarchar(32): malicious|suspicious|clean|unknown

    public string? NormalizedJson { get; set; }                 // nvarchar(max): pulses, adversaries, malwareFamilies, attackIds, tags, validationFlags
    public string? RawResponseJson { get; set; }                // nvarchar(max): raw OTX /general response payload (nullable on error/timeout)
    public DateTime RetrievedAtUtc { get; set; } = DateTime.UtcNow;
}
```

#### Entity B: `ScanComparisonReport` -> Table `ScanComparisonReports`
Stores indexed summary fields plus the exact validated `ComparisonReport` JSON returned by the Cloudflare Agent:

```csharp
public class ScanComparisonReport
{
    public int ScanId { get; set; }
    public Scan Scan { get; set; } = null!;

    public string Verdict { get; set; } = string.Empty;         // nvarchar(32): malicious|suspicious|clean|inconclusive
    public int ConfidenceScore { get; set; }                    // int (0..100)
    public string ExecutiveSummary { get; set; } = string.Empty;// nvarchar(2000)
    public bool IsPartial { get; set; }                         // bit
    public string GenerationMode { get; set; } = "ai";          // nvarchar(32): ai|fallback
    public string? ModelUsed { get; set; }                      // nvarchar(128)

    public string ReportJson { get; set; } = string.Empty;      // nvarchar(max): exact ComparisonReport JSON (§4.1)
    public DateTime GeneratedAtUtc { get; set; } = DateTime.UtcNow;
}
```

#### `Scan` Navigation Additions (`Models/Scan.cs`)
```csharp
public OtxScan? OtxScan { get; set; }
public ScanComparisonReport? ComparisonReport { get; set; }
```

#### `ThreatLensContext.cs` Additions
- `public DbSet<OtxScan> OtxScans { get; set; }`
- `public DbSet<ScanComparisonReport> ScanComparisonReports { get; set; }`
- In `OnModelCreating`:
  - Configure 1:1 `Scan.OtxScan` (`HasKey(o => o.ScanId)`, FK `ScanId` -> `Scans.Id`, `DeleteBehavior.Cascade`, max lengths on `Status`, `ErrorMessage`, `IndicatorType`, `CountryCode`, `Asn`, `DerivedVerdict`).
  - Configure 1:1 `Scan.ComparisonReport` (`HasKey(c => c.ScanId)`, FK `ScanId` -> `Scans.Id`, `DeleteBehavior.Cascade`, max lengths on `Verdict`, `ExecutiveSummary`, `GenerationMode`, `ModelUsed`).
- Cascade lifecycle: Deleting a `Scan` (or deleting an `ApplicationUser`) automatically deletes its `DomainScan`, `IpScan`, `OtxScan`, and `ScanComparisonReport`.

### 2.3 History Reads Without Re-Triggering External APIs or Workers AI
- `ScanService.GetScanByIdAsync(int id, string userId)` and `ScanService.GetScanByIdForAdminAsync(int id)` add:
  ```csharp
  .Include(s => s.DomainScan)
  .Include(s => s.IpScan)
  .Include(s => s.OtxScan)
  .Include(s => s.ComparisonReport)
  ```
- `ScanMappings.FillDetails(ScanDetailDto dto, Scan scan)` maps:
  - Existing `dto.Domain` and `dto.Ip` (unchanged)
  - New nullable `dto.Otx` (`OtxScanDto?`) deserialized from `scan.OtxScan`
  - New nullable `dto.ComparisonReport` (`ComparisonReportDto?`) deserialized from `scan.ComparisonReport.ReportJson`
- `ScanResponseDto` (used by `GET /api/scans` and `GET /api/admin/scans` list tables) stays lightweight and backward-compatible (optionally adding non-breaking nullable `ComparisonVerdict` / `HasComparisonReport` only if needed later; existing fields never change).
- **Result:** Opening `/scans/:id` or inspecting a scan in `/admin` / `/admin/users` performs a pure SQL Server read and **never** calls VirusTotal, AlienVault OTX, or Cloudflare Workers AI.

### 2.4 EF Core Migration Commands
Run inside `ThreatLens.Api/`:
```powershell
dotnet ef migrations add AddOtxAndComparisonReportTables
dotnet ef database update
```

---

## 3. Cloudflare Agent (`E:\dotNET projects\cloudflare-agent`)

All Cloudflare Workers and Agents SDK code is strictly isolated inside `E:\dotNET projects\cloudflare-agent\`.

### 3.1 Package Layout & Strict TypeScript Setup
```text
cloudflare-agent/
├── package.json            # dependencies: agents, ai, zod; devDependencies: wrangler, typescript, @cloudflare/workers-types
├── tsconfig.json           # "strict": true, verbatimModuleSyntax: true, erasableSyntaxOnly: true, noUnusedLocals/Parameters
├── wrangler.jsonc          # nodejs_compat, ai binding ("AI"), SQLite Durable Object ("ComparisonAgent"), vars.AI_MODEL
├── .gitignore              # ignores node_modules/, .wrangler/, .dev.vars
├── .dev.vars.example       # AGENT_SHARED_SECRET=replace-with-local-dev-secret
└── src/
    ├── index.ts            # Worker fetch entrypoint, Bearer auth check, Zod validation, agent routing
    ├── agent.ts            # ComparisonAgent extends Agent<Env, ComparisonAgentState>
    ├── schemas.ts          # Zod schemas & strict TS types for ComparisonRequest & ComparisonReport
    ├── analyzer.ts         # Deterministic pre-comparison checks (verdict match, whitelist conflicts, geo/ASN diff)
    └── fallback.ts         # Deterministic fallback builder if Workers AI times out or fails validation
```

### 3.2 Wrangler Bindings (`wrangler.jsonc`)
```jsonc
{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "threatlens-comparison-agent",
  "main": "src/index.ts",
  "compatibility_date": "2026-06-11",
  "compatibility_flags": ["nodejs_compat"],
  "ai": {
    "binding": "AI"
  },
  "durable_objects": {
    "bindings": [
      { "name": "ComparisonAgent", "class_name": "ComparisonAgent" }
    ]
  },
  "migrations": [
    { "tag": "v1", "new_sqlite_classes": ["ComparisonAgent"] }
  ],
  "vars": {
    "AI_MODEL": "@cf/meta/llama-3.3-70b-instruct-fp8-fast"
  }
}
```
- Secrets (`AGENT_SHARED_SECRET`) are stored in `.dev.vars` locally (gitignored) and deployed via `wrangler secret put AGENT_SHARED_SECRET`.

### 3.3 Agent Execution Flow (`agents` + `createAI` + `generateText`)
1. **Request Authentication & Validation (`src/index.ts`):**
   - `GET /health` -> `200 { status: "ok", model }`.
   - `POST /api/compare` verifies `Authorization: Bearer <AGENT_SHARED_SECRET>` (constant-time comparison), validates the JSON body with `ComparisonRequestSchema` (`zod`), and dispatches to a target-keyed `ComparisonAgent` Durable Object instance via `getAgentByName(env.ComparisonAgent, targetKey)`.
2. **Deterministic Signal Pre-Analysis (`src/analyzer.ts`):**
   - Inspects normalized API #1 (`source1`) and API #2 (`source2`) payloads to extract factual comparison signals before invoking the LLM:
     - Source availability flags (`isPartial`, which source degraded).
     - Verdict comparison (agreement vs. conflict).
     - False-positive clues (e.g., VT detections > 0 while OTX `validationFlags` marks a CDN/whitelist).
     - Coverage gaps (e.g., VT 0 malicious detections while OTX lists active malware/C2 pulses).
     - Infrastructure cross-check for IPs (`country` / `ASN` agreement or mismatch).
     - Deterministic confidence ceiling (capped at `<= 60` when `isPartial === true`).
3. **Workers AI Structured Synthesis (`src/agent.ts`):**
   - Initializes the Workers AI provider using `createAI` from `agents/models/ai-sdk`:
     ```typescript
     import { Agent } from "agents";
     import { createAI } from "agents/models/ai-sdk";
     import { generateText, Output } from "ai";

     const ai = createAI({ binding: this.env.AI });
     const model = ai(this.env.AI_MODEL);

     const { output } = await generateText({
       model,
       output: Output.object({ schema: ComparisonReportSchema }),
       system: COMPARISON_SYSTEM_PROMPT,
       prompt: JSON.stringify({ request, preAnalysis }),
     });
     ```
   - System prompt instructs the model to ground every claim strictly in the provided API #1, API #2, and `preAnalysis` facts—never inventing detections, pulse counts, malware names, or CVEs—and to reflect partial-source status honestly.
   - Re-validates the structured output with `ComparisonReportSchema.safeParse(...)`, enforces server-owned fields (`target`, `targetType`, `generatedAt`, `isPartial`, confidence cap when partial), and records compact comparison history metadata in Durable Object SQLite state (`lastComparedAt`, `comparisonCount`).
4. **Deterministic Fallback (`src/fallback.ts`):**
   - If Workers AI throws, times out, or fails schema validation, `ComparisonAgent` constructs a valid `ComparisonReport` directly from `preAnalysis`, sets `isPartial = true` and `X-Comparison-Mode: fallback` response header, and returns `200` with a schema-valid payload so the user still gets a reliable structured comparison.

---

## 4. Shared API & React + Tailwind CSS Contract

### 4.1 Exact JSON Schema for `ComparisonReport`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://threatlens.local/schemas/comparison-report.json",
  "title": "ComparisonReport",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "target",
    "targetType",
    "executiveSummary",
    "verdict",
    "confidenceScore",
    "agreements",
    "discrepancies",
    "source1Summary",
    "source2Summary",
    "isPartial",
    "generatedAt"
  ],
  "properties": {
    "target": {
      "type": "string",
      "minLength": 1
    },
    "targetType": {
      "type": "string",
      "enum": ["Domain", "IpAddress"]
    },
    "executiveSummary": {
      "type": "string",
      "minLength": 1,
      "maxLength": 1500
    },
    "verdict": {
      "type": "string",
      "enum": ["malicious", "suspicious", "clean", "inconclusive"]
    },
    "confidenceScore": {
      "type": "integer",
      "minimum": 0,
      "maximum": 100
    },
    "agreements": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["category", "summary", "evidence"],
        "properties": {
          "category": {
            "type": "string",
            "enum": ["verdict", "reputation", "infrastructure", "threat_context"]
          },
          "summary": { "type": "string", "minLength": 1 },
          "evidence": {
            "type": "array",
            "items": { "type": "string" }
          }
        }
      }
    },
    "discrepancies": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "category",
          "severity",
          "summary",
          "source1Claim",
          "source2Claim",
          "resolutionNote"
        ],
        "properties": {
          "category": {
            "type": "string",
            "enum": [
              "verdict_conflict",
              "false_positive_signal",
              "coverage_gap",
              "infrastructure_mismatch",
              "source_unavailable"
            ]
          },
          "severity": {
            "type": "string",
            "enum": ["low", "medium", "high"]
          },
          "summary": { "type": "string", "minLength": 1 },
          "source1Claim": { "type": "string", "minLength": 1 },
          "source2Claim": { "type": "string", "minLength": 1 },
          "resolutionNote": { "type": "string", "minLength": 1 }
        }
      }
    },
    "source1Summary": { "$ref": "#/$defs/sourceSummary" },
    "source2Summary": { "$ref": "#/$defs/sourceSummary" },
    "isPartial": {
      "type": "boolean"
    },
    "generatedAt": {
      "type": "string",
      "format": "date-time"
    }
  },
  "$defs": {
    "sourceSummary": {
      "type": "object",
      "additionalProperties": false,
      "required": ["provider", "status", "verdict", "keySignals", "metadata"],
      "properties": {
        "provider": { "type": "string", "minLength": 1 },
        "status": {
          "type": "string",
          "enum": ["ok", "not_found", "rate_limited", "timeout", "error"]
        },
        "verdict": {
          "type": "string",
          "enum": ["malicious", "suspicious", "clean", "unknown"]
        },
        "keySignals": {
          "type": "array",
          "items": { "type": "string" }
        },
        "metadata": {
          "type": "object",
          "additionalProperties": {
            "type": ["string", "number", "boolean", "null"]
          }
        }
      }
    }
  }
}
```

#### Example `ComparisonReport` JSON
```json
{
  "target": "185.220.101.1",
  "targetType": "IpAddress",
  "executiveSummary": "VirusTotal and AlienVault OTX both assess 185.220.101.1 as malicious, with 9 AV vendor detections in VirusTotal and 14 community threat pulses in OTX referencing brute-force and scanning activity from a public Tor exit node.",
  "verdict": "malicious",
  "confidenceScore": 84,
  "agreements": [
    {
      "category": "verdict",
      "summary": "Both sources flag this IP as malicious.",
      "evidence": [
        "VirusTotal: 9 malicious, 2 suspicious detections (reputation -12)",
        "AlienVault OTX: 14 active pulses citing scanning and credential abuse"
      ]
    },
    {
      "category": "infrastructure",
      "summary": "Both sources report German hosting under AS205100.",
      "evidence": ["Country: DE", "ASN: 205100"]
    }
  ],
  "discrepancies": [
    {
      "category": "false_positive_signal",
      "severity": "medium",
      "summary": "OTX identifies shared Tor exit-node usage, whereas VirusTotal provides flat vendor flags without shared-infrastructure context.",
      "source1Claim": "9 security vendors classify the IP as malicious.",
      "source2Claim": "Tagged in community pulses as a public Tor exit relay with mixed traffic.",
      "resolutionNote": "Correlate with internal auth/firewall logs before applying permanent IP-wide blocks."
    }
  ],
  "source1Summary": {
    "provider": "VirusTotal",
    "status": "ok",
    "verdict": "malicious",
    "keySignals": [
      "9 malicious / 2 suspicious / 61 harmless detections",
      "Reputation: -12",
      "AS Owner: F3 Netze e.V. (AS205100, DE)"
    ],
    "metadata": {
      "reputation": -12,
      "maliciousDetections": 9,
      "suspiciousDetections": 2,
      "country": "DE",
      "asn": 205100
    }
  },
  "source2Summary": {
    "provider": "AlienVault OTX",
    "status": "ok",
    "verdict": "malicious",
    "keySignals": [
      "14 community threat pulses",
      "Tags: tor-exit, ssh-bruteforce, scanner",
      "No benign whitelist validation flags"
    ],
    "metadata": {
      "pulseCount": 14,
      "countryCode": "DE",
      "asn": "AS205100"
    }
  },
  "isPartial": false,
  "generatedAt": "2026-12-06T11:15:00.000Z"
}
```

### 4.2 `ThreatLens.Api` Orchestration & Endpoints

All existing routes (`/api/scans`, `/api/scans/{id}`, `/api/admin/scans`, `/api/admin/scans/{id}`) keep their exact HTTP contracts. `ScanDetailDto` and `AdminScanDetailDto` receive two **additive, nullable** fields:
- `otx?: OtxScanDto | null`
- `comparisonReport?: ComparisonReportDto | null`

#### Additive Comparison Endpoints
| Method | Route | Auth | Orchestration Flow |
| --- | --- | --- | --- |
| `POST` | `/api/scans/compare` | `[Authorize]` | 1. Validate `CreateScanDto.Target` via `TargetValidator` (`400` if invalid).<br/>2. Run `VirusTotalService` (API #1) and `OtxService` (API #2) in parallel with independent fault isolation (§1.4).<br/>3. POST normalized `source1` + `source2` payloads to `ComparisonAgentClient` (`POST /api/compare`, 30s timeout, `Bearer` shared secret).<br/>4. Save `Scan` (+ `DomainScan`/`IpScan`), `OtxScan`, and `ScanComparisonReport` in SQL Server via `ThreatLensContext`.<br/>5. Return `200 ScanDetailDto` (containing API #1 data, `otx`, and `comparisonReport`). |
| `POST` | `/api/scans/{id}/compare` | `[Authorize]` *(owner-scoped)* | Enriches an **existing** saved scan `{id}` (query param `?refresh=true` optional):<br/>1. Load caller-owned `Scan` (+ `DomainScan`, `IpScan`, `OtxScan`, `ComparisonReport`). Return `404` if not found.<br/>2. If `ComparisonReport != null` and `refresh != true`, return saved `ScanDetailDto` directly from SQL Server (zero external calls).<br/>3. Otherwise reuse saved VT fields (no extra VT call!), fetch `OtxService` if missing/refreshing, call `ComparisonAgentClient`, upsert `OtxScan` + `ScanComparisonReport`, save to SQL Server, and return `200 ScanDetailDto`. |
| `POST` | `/api/admin/scans/{id}/compare` | `[Authorize(Roles = "Admin")]` | Same cached-or-generate comparison enrichment for any scan in admin audit views; returns `200 AdminScanDetailDto`. |

#### Configuration Keys (`ThreatLens.Api`)
- `appsettings.json` (non-secret defaults only):
  ```json
  "CloudflareAgent": {
    "BaseUrl": "http://localhost:8787/"
  }
  ```
- .NET User Secrets / Environment Variables (never committed):
  - `AlienVaultOtx:ApiKey`
  - `CloudflareAgent:SharedSecret`

### 4.3 `ThreatLens.ui` Models & Tailwind CSS v4 Presentation

#### TypeScript Models (`src/types/threatlens.ts` + `src/types/comparison.ts`)
- Add strict interfaces in `src/types/comparison.ts` (`OtxPulseSummaryDto`, `OtxValidationFlagDto`, `OtxScanDto`, `ComparisonAgreementDto`, `ComparisonDiscrepancyDto`, `SourceSummaryDto`, `ComparisonReportDto`, union literals for `ComparisonVerdict`, `SourceStatus`, `SourceVerdict`, `DiscrepancySeverity`).
- Extend `ScanDetailDto` in `src/types/threatlens.ts` additively (inheriting into `AdminScanDetailDto`):
  ```ts
  export interface ScanDetailDto extends ScanResponseDto {
    domain?: DomainScanDto | null;
    ip?: IpScanDto | null;
    otx?: OtxScanDto | null;
    comparisonReport?: ComparisonReportDto | null;
  }
  ```
- Add dedicated API helper `src/api/comparisons.ts` (`createComparedScan`, `compareExistingScan`, `compareAdminScan`) using the shared Axios `api` client so comparison calls stay cleanly separated from existing `/scans` calls.

#### UI Integration & Tailwind CSS v4 Component Structure
All existing pages, filters, role-gating (`GuestRestrictionBanner`, `AdminPage`, `AdminUsersPage`), and `ScanResultCard` remain intact.

1. **`DashboardPage.tsx` (`/dashboard`):**
   - Keeps the existing **"Start Scan"** button (`POST /api/scans`) untouched.
   - Adds a secondary action button **"Scan & Compare (VT + OTX)"** (`POST /api/scans/compare`) that runs the full multi-source scan + AI comparison, persists to SQL Server, refreshes scan history, and navigates directly to `/scans/{id}`.
2. **`ScanDetailsPage.tsx` (`/scans/:id`):**
   - Loads `GET /api/scans/{id}` once from SQL Server (no external API or Workers AI calls).
   - Renders the existing `<ScanResultCard scan={scan} />` (API #1 VirusTotal card) unchanged.
   - Below `<ScanResultCard />`:
     - **When `scan.comparisonReport` exists (loaded from history):** immediately renders `<ComparisonReportPanel report={scan.comparisonReport} otx={scan.otx} />` with a subtle `Saved report` badge and an optional **"Re-run Comparison"** button (`?refresh=true`).
     - **When `scan.comparisonReport` is `null` (legacy single-API scan):** renders an inline CTA card (`bg-slate-900 border border-slate-800 rounded-xl p-5`) with **"Compare with AlienVault OTX & AI"** button calling `POST /api/scans/{id}/compare`, displaying an inline spinner while running, and replacing the CTA with `<ComparisonReportPanel />` once saved.
3. **`AdminPage.tsx` & `AdminUsersPage.tsx`:**
   - When an admin selects a scan (`GET /api/admin/scans/{id}`), renders `<ComparisonReportPanel />` directly beneath `<ScanResultCard />` whenever `selectedScan.comparisonReport` is already saved, or offers a **"Generate Comparison"** action (`POST /api/admin/scans/{id}/compare`).
4. **`ComparisonReportPanel.tsx` (Tailwind CSS v4 dark slate/cyan theme):**
   - **Partial-Result Warning Banner** *(when `report.isPartial === true`)*: `bg-amber-950/30 border border-amber-800/60 text-amber-300 rounded-xl p-3 text-xs` explaining which source or synthesis step degraded.
   - **Verdict & Confidence Header** (`bg-slate-900 border border-slate-800 rounded-xl p-6`):
     - Verdict pill: `malicious` (`bg-red-950 text-red-400 border-red-800`), `suspicious` (`bg-amber-950 text-amber-400 border-amber-800`), `clean` (`bg-emerald-950 text-emerald-400 border-emerald-800`), `inconclusive` (`bg-slate-800 text-slate-300 border-slate-700`).
     - Confidence score bar (`0–100%`) + `generatedAt` timestamp.
     - Executive summary block (`text-sm text-slate-200 leading-relaxed`).
   - **Source Comparison Grid** (`grid-cols-1 md:grid-cols-2 gap-4`):
     - **API #1 Card (VirusTotal):** `source1Summary` status pill, verdict badge, bulleted `keySignals`.
     - **API #2 Card (AlienVault OTX):** `source2Summary` status pill, verdict badge, bulleted `keySignals`, plus expandable/compact saved `otx` detail chips (pulse count, top pulse names, malware families, adversaries, MITRE ATT&CK IDs, whitelist validation flags).
   - **Agreements & Discrepancies Grid** (`grid-cols-1 lg:grid-cols-2 gap-4`):
     - **Agreements:** Emerald check icon (`CheckCircle`), category tag, summary, and evidence pills.
     - **Discrepancies / Conflicts:** Severity-colored left border (`border-l-2 border-red-500` / `border-amber-500` / `border-slate-600`), side-by-side **VirusTotal** vs. **AlienVault OTX** claim rows, and analyst `resolutionNote`.

---

## 5. Verification Checklist

- [ ] **Non-breaking EF Core migration:** `dotnet ef database update` succeeds against existing `ThreadLensDB` with historical `Scans`, `DomainScans`, and `IpScans` rows intact.
- [ ] **History read isolation:** Navigating to `/scans/:id` for a previously compared scan renders `ScanResultCard`, `OtxScanDto`, and `ComparisonReportPanel` with **zero** calls to VirusTotal, AlienVault OTX, or `cloudflare-agent`.
- [ ] **Partial failure resilience:** Simulated OTX timeout/429 or VT failure still produces a saved partial comparison (`isPartial: true`, `confidenceScore <= 60`); simulated Workers AI error falls back deterministically.
- [ ] **Strict builds & lint:**
  - `ThreatLens.Api`: `dotnet build` passes cleanly.
  - `cloudflare-agent`: `npx tsc --noEmit` passes under `"strict": true` and `npx wrangler dev` serves `POST /api/compare`.
  - `ThreatLens.ui`: `npm run build` (`tsc -b && vite build`) and `npm run lint` pass with zero errors.
