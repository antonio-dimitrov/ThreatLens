# ThreatLens Backend & Cloudflare Agent Architecture

This document explains how **`ThreatLens.Api`** (`.NET 10` REST API + MS SQL Server) and **`cloudflare-agent`** (standalone TypeScript Cloudflare Worker + Agents SDK + Workers AI) are structured, why each file exists, how requests flow end-to-end, and how resilient fallbacks work.

---

## 1. End-to-End Request Lifecycle & Data Flow

### 1.1 Multi-Source Scan & Comparison Pipeline (`POST /api/scans/compare`)

```mermaid
flowchart TD
    Client["Authenticated HTTP Client<br/>(Bearer JWT)"] --> Ctrl["ScansController / AdminScansController"]
    Ctrl --> Val["TargetValidator<br/>(Domain vs IPv4 / IPv6)"]
    Val -->|Invalid target| BadReq["HTTP 400 Bad Request"]
    Val -->|Valid target| CompSvc["ComparisonService"]

    subgraph Parallel["Parallel Fault-Isolated External Lookups (Task.WhenAll)"]
        VT["API #1: VirusTotalService<br/>(15s timeout, x-apikey)"]
        OTX["API #2: OtxService<br/>(10s timeout, X-OTX-API-KEY)"]
    end

    CompSvc --> VT
    CompSvc --> OTX

    VT --> CheckBoth{"Both API #1 & API #2<br/>failed hard?"}
    OTX --> CheckBoth
    CheckBoth -->|Yes| ErrOut["ComparisonAgentException<br/>-> GlobalExceptionHandler<br/>(HTTP 502 / 504 ProblemDetails)"]

    CheckBoth -->|At least 1 succeeded| AgentClient["ComparisonAgentClient<br/>(POST /api/compare, 30s timeout,<br/>Bearer AGENT_SHARED_SECRET)"]

    subgraph Worker["cloudflare-agent (Isolated Cloudflare Worker)"]
        WEntry["src/index.ts<br/>Bearer Auth + Zod Validation"]
        WAgent["src/agent.ts (ComparisonAgent DO)<br/>src/analyzer.ts Pre-Analysis"]
        WAI["Workers AI via createAI +<br/>AI SDK v7 generateText / Output.object"]
        WFall["src/fallback.ts<br/>Deterministic Agent Fallback<br/>(mode: agent-fallback)"]

        WEntry --> WAgent
        WAgent --> WAI
        WAI -->|AI error / quota / invalid schema| WFall
    end

    AgentClient -->|Reachable & valid JSON| WEntry
    WAI -->|mode: cloudflare-agent| AgentClient
    WFall -->|mode: agent-fallback| AgentClient

    AgentClient -->|Unreachable / timeout / 5xx / malformed JSON| LocalFB["LocalComparisonReportBuilder<br/>Deterministic C# Fallback<br/>(mode: local-fallback)"]

    AgentClient --> SaveDB["ThreatLensContext (EF Core)<br/>Atomic Save to MS SQL Server"]
    LocalFB --> SaveDB

    subgraph SQL["MS SQL Server (ThreadLensDB)"]
        TScan["Scans (PK Id, UserId FK)"]
        TDom["DomainScans (1:1 PK/FK ScanId)"]
        TIp["IpScans (1:1 PK/FK ScanId)"]
        TOtx["OtxScans (1:1 PK/FK ScanId)"]
        TRep["ScanComparisonReports (1:1 PK/FK ScanId)"]
    end

    SaveDB --> SQL
    SQL --> Map["ScanMappings.ToDetailDto()"]
    Map --> Resp["HTTP 200 ScanDetailDto<br/>(VT + OTX + ComparisonReport)"]
```

### 1.2 History Read Path (`GET /api/scans/{id}` & `GET /api/admin/scans/{id}`)
1. Controller calls `ScanService.GetScanByIdAsync` (owner-scoped) or `GetScanByIdForAdminAsync` (admin-only).
2. EF Core queries `Scans` with `.AsNoTracking().Include(DomainScan).Include(IpScan).Include(OtxScan).Include(ComparisonReport)`.
3. `ScanMappings` deserializes `OtxScan.NormalizedJson` and `ScanComparisonReport.ReportJson` (backfilling `GenerationMode` if needed) and returns `ScanDetailDto` / `AdminScanDetailDto`.
4. **Zero external HTTP calls and zero Workers AI calls** occur when viewing saved scan history.

### 1.3 Resilience & Fallback Matrix

| Failure Scenario | Handled By | Saved to SQL Server? | `generationMode` | `isPartial` | HTTP Result |
| --- | --- | --- | --- | --- | --- |
| Both APIs + Workers AI succeed | `ComparisonService` -> `ComparisonAgent` | Yes (all tables) | `"cloudflare-agent"` | `false` | `200 OK` |
| VirusTotal fails/times out; OTX succeeds | `ComparisonService.FetchVirusTotalSafeAsync` | Yes (`Scan` VT cols `null` + `OtxScan` + report) | `"cloudflare-agent"` / fallback | `true` (`confidence <= 60`) | `200 OK` |
| OTX fails/times out/429; VirusTotal succeeds | `OtxService.GetNormalizedReportSafeAsync` | Yes (`Scan` + degraded `OtxScan` + report) | `"cloudflare-agent"` / fallback | `true` (`confidence <= 60`) | `200 OK` |
| Workers AI fails/quota hit inside Worker | `cloudflare-agent/src/fallback.ts` | Yes (all tables) | `"agent-fallback"` | Only if an API failed | `200 OK` |
| Cloudflare Agent stopped / unreachable / 5xx / malformed JSON | `LocalComparisonReportBuilder.Build` | Yes (all tables) | `"local-fallback"` | Only if an API failed | `200 OK` |
| **Both** VirusTotal and AlienVault OTX fail hard | `ComparisonService` -> `GlobalExceptionHandler` | **No** (avoids empty junk rows) | — | — | `502` or `504` `ProblemDetails` |

---

## 2. Complete File-by-File Directory Map

### 2.1 `ThreatLens.Api/` (`.NET 10` Web API)

#### Root & Configuration
| File | Role |
| --- | --- |
| `Program.cs` | Composition root: registers controllers, OpenAPI, DI extensions, middleware pipeline, and startup `IdentitySeeder`. |
| `ThreatLens.Api.csproj` | `.NET 10` project manifest (`UserSecretsId`, EF Core SQL Server, Identity, JWT Bearer, OpenAPI). |
| `appsettings.json` | Non-secret defaults (`DefaultConnectionString`, `Jwt:Issuer`/`Audience`, `Cors`, `AlienVaultOtx:BaseUrl`, `CloudflareAgent:BaseUrl`). |
| `appsettings.Development.json` | Development overrides pointing `CloudflareAgent:BaseUrl` to `http://127.0.0.1:8787/`. |
| `Properties/launchSettings.json` | Local Kestrel profiles (`http://localhost:5116` and `https://localhost:7062;http://localhost:5116`). |
| `WeatherForecast.cs` | Default ASP.NET Core template model (unused by ThreatLens domain logic). |

#### Controllers (`ThreatLens.Api/Controllers/`)
| File | Route & Auth | Role |
| --- | --- | --- |
| `AuthController.cs` | `/api/auth` (anonymous) | Account registration (assigns `Guest`) and credential login issuing Bearer JWTs. |
| `ScansController.cs` | `/api/scans` (`[Authorize]`) | Owner-scoped scan history, single-API VT scan (`POST`), multi-source compare (`POST /compare`), existing-scan compare (`POST /{id}/compare`), and delete. |
| `AdminScansController.cs` | `/api/admin/scans` (`Admin`) | Cross-user scan audit listing, detail inspection, and admin comparison enrichment. |
| `AdminUsersController.cs` | `/api/admin/users` (`Admin`) | User directory listing, role reassignment, and user deletion (blocking self-modification). |
| `ProfileController.cs` | `/api/profile` (`[Authorize]`) | Self-service profile fetch, avatar update, and self-account deletion. |
| `WeatherForecastController.cs` | `/WeatherForecast` (anonymous) | Default ASP.NET Core scaffold endpoint (unused by ThreatLens). |

#### Data & Infrastructure (`ThreatLens.Api/Data/` & `Infrastructure/`)
| File | Role |
| --- | --- |
| `Data/ThreatLensContext.cs` | `IdentityDbContext<ApplicationUser>` configuring `Scans`, `DomainScans`, `IpScans`, `OtxScans`, and `ScanComparisonReports` (1:1 shared-PK `ScanId`, cascade deletes, `(UserId, CreatedAtUtc)` index). |
| `Infrastructure/ServiceCollectionExtensions.cs` | Registers typed `HttpClient`s (`VirusTotalService`, `OtxService`, `ComparisonAgentClient`), scoped services, SQL Server DbContext, Identity Core, CORS policy helper, and error handling. |
| `Infrastructure/JwtAuthenticationExtensions.cs` | Startup-validated `JwtSettings` binding + HMAC-SHA256 JWT Bearer authentication + dev challenge diagnostics. |
| `Infrastructure/GlobalExceptionHandler.cs` | `IExceptionHandler` mapping `VirusTotalException`, `OtxException`, `ComparisonAgentException`, and unexpected errors into RFC 7807 `ProblemDetails`. |
| `Infrastructure/IdentitySeeder.cs` | Startup idempotent seeder creating `Admin`, `User`, and `Guest` roles and the bootstrap local dev admin account. |

#### Services (`ThreatLens.Api/Services/`)
| File | Role |
| --- | --- |
| `ScanService.cs` | Core SQL Server CRUD and history queries (eager-loading `DomainScan`, `IpScan`, `OtxScan`, `ComparisonReport`), single-API VT scan creation, and `AdminScanItem` record. |
| `ComparisonService.cs` | Orchestrates parallel VT + OTX fault-isolated lookups, Cloudflare Agent invocation, automatic C# local fallback, existing-scan caching/enrichment, and SQL Server saves. |
| `VirusTotalService.cs` | Typed `HttpClient` (15s timeout) for VirusTotal v3 `domains/{domain}` and `ip_addresses/{ip}` endpoints with `CancellationToken` support. |
| `VirusTotalException.cs` | Translated VirusTotal upstream exception (`422` / `429` / `502` / `504`). |
| `OtxService.cs` | Fault-isolated typed `HttpClient` (10s timeout) for AlienVault OTX v1 `indicators/{domain|IPv4|IPv6}/{target}/general`; normalizes pulses, malware, adversaries, ATT&CK IDs, tags, and whitelist validation flags. |
| `OtxException.cs` | Domain exception for OTX upstream errors mapped by `GlobalExceptionHandler`. |
| `ComparisonAgentClient.cs` | Typed `HttpClient` (30s timeout) sending Bearer-authenticated `POST /api/compare` requests to `cloudflare-agent`, validating response structure, and reading `X-Comparison-Mode` / `X-Comparison-Model`. |
| `ComparisonAgentException.cs` | Exception representing Cloudflare Agent unavailability/malformed output or total dual-API failure. |
| `LocalComparisonReportBuilder.cs` | Pure C# deterministic fallback builder generating schema-valid `ComparisonReportDto` (`generationMode: "local-fallback"`) whenever `cloudflare-agent` is unavailable or returns bad JSON. |
| `TargetValidator.cs` | Validates and classifies raw target strings into `TargetType.Domain`, `TargetType.IpAddress`, or `null`. |
| `AuthService.cs` / `IAuthService.cs` | Identity password/lockout verification, HMAC-SHA256 JWT minting, and user deletion. |
| `AdminUserService.cs` | Admin user listing, role replacement validation, and deletion with self-protection guards. |
| `JwtSettings.cs` | DataAnnotation-validated configuration options for the `Jwt` section. |

#### Models (`ThreatLens.Api/Models/`)
| File | Role |
| --- | --- |
| `Scan.cs` | Root EF Core entity (`Scans`) with nullable VT metrics and 1:1 navigations (`DomainScan`, `IpScan`, `OtxScan`, `ComparisonReport`). |
| `DomainScan.cs` / `IpScan.cs` | 1:1 shared-PK VirusTotal extension entities (`DomainScans` WHOIS, `IpScans` geo/ASN). |
| `OtxScan.cs` | 1:1 shared-PK AlienVault OTX entity (`OtxScans`) storing normalized scalars, `NormalizedJson`, and bounded `RawResponseJson`. |
| `ScanComparisonReport.cs` | 1:1 shared-PK comparison entity (`ScanComparisonReports`) storing summary columns (`Verdict`, `ConfidenceScore`, `GenerationMode`, `IsPartial`) and full `ReportJson`. |
| `OtxNormalizedData.cs` | In-memory normalized OTX models (`OtxNormalizedData`, `OtxNormalizedPayload`, `OtxPulseSummary`, `OtxValidationFlag`). |
| `Otx/OtxGeneralResponse.cs` | Raw JSON deserialization contracts for OTX `/general` using `JsonElement` for polymorphic fields. |
| `VirusTotal/*.cs` (7 files) | Raw JSON deserialization contracts for VirusTotal v3 domain/IP responses and `last_analysis_stats`. |
| `TargetType.cs` | Enum (`Domain`, `IpAddress`). |
| `ApplicationUser.cs` / `AppRoles.cs` | Custom Identity user (`ProfilePictureUrl`) and role constants (`Admin`, `User`, `Guest`). |

#### DTOs (`ThreatLens.Api/DTOs/`)
| File | Role |
| --- | --- |
| `ScanMappings.cs` | Static projection helpers mapping entities to response DTOs, deserializing saved JSON safely, and backfilling `GenerationMode`. |
| `CreateScanDto.cs` | Request body (`target`) for `POST /api/scans` and `POST /api/scans/compare`. |
| `ScanResponseDto.cs` / `ScanDetailDto.cs` | Base scan summary and full detail response contracts (with nullable `Domain`, `Ip`, `Otx`, `ComparisonReport`). |
| `DomainScanDto.cs` / `IpScanDto.cs` / `OtxScanDto.cs` | Sub-DTOs for VirusTotal WHOIS, VirusTotal IP/ASN, and AlienVault OTX enrichment. |
| `ComparisonReportDto.cs` | Shared JSON contract for comparison reports (`target`, `executiveSummary`, `verdict`, `confidenceScore`, `agreements[]`, `discrepancies[]`, `source1Summary`, `source2Summary`, `isPartial`, `generationMode`, `fallbackReason`, `generatedAt`). |
| `AdminScanDto.cs` / `AdminScanDetailDto.cs` | Admin scan summary and detail DTOs adding `UserId` and `UserEmail`. |
| `RegisterRequestDto.cs` / `JwtLoginRequestDto.cs` | Auth request DTOs. |
| `ChangeRoleDto.cs` / `UpdatePictureDto.cs` / `UserDto.cs` | Profile and admin user management DTOs. |

---

### 2.2 `cloudflare-agent/` (Standalone Cloudflare Worker & Agents SDK)

| File | Role |
| --- | --- |
| `package.json` | Isolated Worker manifest (`agents`, `ai` v7, `zod` v4, `wrangler`, `typescript`, `@cloudflare/workers-types`) with `dev`, `typecheck`, and `deploy` scripts. |
| `tsconfig.json` | Strict TypeScript configuration (`strict: true`, `verbatimModuleSyntax`, `erasableSyntaxOnly`, `noUnusedLocals/Parameters`, `noEmit`). |
| `wrangler.jsonc` | Wrangler runtime config: `nodejs_compat`, Workers AI binding (`AI`), SQLite Durable Object (`ComparisonAgent`), and default `vars.AI_MODEL`. |
| `.dev.vars.example` | Template documenting required local secret `AGENT_SHARED_SECRET` (copied to gitignored `.dev.vars`). |
| `src/index.ts` | Worker `fetch` entry point: serves `GET /health`, enforces constant-time Bearer `AGENT_SHARED_SECRET` auth + Zod request validation on `POST /api/compare`, dispatches to target-keyed `ComparisonAgent` via `getAgentByName`, and returns `X-Comparison-Mode` / `X-Comparison-Model` headers. |
| `src/agent.ts` | `ComparisonAgent extends Agent<Env, ComparisonAgentState>`: runs `runPreAnalysis`, initializes Workers AI via `createAI({ binding: this.env.AI })`, invokes AI SDK v7 `generateText` with `Output.object({ schema: AiSynthesisOutputSchema })`, validates output, updates DO SQLite state, and falls back to `src/fallback.ts` on any AI error. |
| `src/analyzer.ts` | Pure deterministic pre-analysis computing source verdicts, degradation flags, agreements, conflicts, whitelist false-positive clues, IP geo/ASN checks, and partial confidence ceilings (`<= 60`). |
| `src/fallback.ts` | Worker-side deterministic report builder (`generationMode: "agent-fallback"`) guaranteeing a valid `ComparisonReport` even if Workers AI fails or exceeds free daily neurons. |
| `src/schemas.ts` | Strict Zod v4 validation schemas and inferred TypeScript types for `ComparisonRequest`, `AiSynthesisOutput`, and `ComparisonReport`. |

---

## 3. Configuration, Secrets & Local Startup Checklist

### 3.1 Secrets & Environment Matrix (Never Commit Secrets)

| Key | Where It Lives | Purpose |
| --- | --- | --- |
| `Jwt:SecretKey` | `ThreatLens.Api` User Secrets / env | HMAC-SHA256 JWT signing key (min 32 chars, validated on startup). |
| `VirusTotal:ApiKey` | `ThreatLens.Api` User Secrets / env | VirusTotal API v3 `x-apikey` header. |
| `AlienVaultOtx:ApiKey` | `ThreatLens.Api` User Secrets / env | AlienVault OTX API v1 `X-OTX-API-KEY` header. |
| `CloudflareAgent:SharedSecret` | `ThreatLens.Api` User Secrets / env | Bearer token sent to `cloudflare-agent` (must match `AGENT_SHARED_SECRET`). |
| `AGENT_SHARED_SECRET` | `cloudflare-agent/.dev.vars` (gitignored) / `wrangler secret put` | Bearer token validated by `cloudflare-agent/src/index.ts`. |
| `CloudflareAgent:BaseUrl` | `appsettings.Development.json` *(non-secret)* | Local Worker URL (`http://127.0.0.1:8787/`). |
| `AI_MODEL` | `cloudflare-agent/wrangler.jsonc` `vars` *(non-secret)* | Workers AI model ID (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`). |

### 3.2 Local Startup Checklist

1. **Configure `ThreatLens.Api` User Secrets** (one-time setup inside `E:\dotNET projects\ThreatLens.Api`):
   ```powershell
   dotnet user-secrets set "Jwt:SecretKey" "<min-32-char-secret>"
   dotnet user-secrets set "VirusTotal:ApiKey" "<virustotal-api-key>"
   dotnet user-secrets set "AlienVaultOtx:ApiKey" "<otx-api-key>"
   dotnet user-secrets set "CloudflareAgent:SharedSecret" "<same-as-dev-vars>"
   ```
2. **Verify `cloudflare-agent/.dev.vars`** (gitignored) contains:
   ```ini
   AGENT_SHARED_SECRET=<same-as-CloudflareAgent:SharedSecret>
   ```
3. **Ensure SQL Server schema is up to date** (in Visual Studio Package Manager Console targeting `ThreatLens.Api`):
   ```powershell
   Update-Database
   ```
4. **Start `cloudflare-agent`** (requires `npx wrangler login` for live Workers AI; optional if testing C# local fallback):
   ```powershell
   cd "E:\dotNET projects\cloudflare-agent"
   npm run dev
   # Listening on http://127.0.0.1:8787 (GET /health, POST /api/compare)
   ```
5. **Start `ThreatLens.Api`**:
   ```powershell
   cd "E:\dotNET projects\ThreatLens.Api"
   dotnet run --launch-profile http
   # Listening on http://localhost:5116
   ```
6. **Verify Health & Build Commands**:
   ```powershell
   # Backend build check
   dotnet build "E:\dotNET projects\ThreatLens.Api\ThreatLens.Api.csproj"

   # Cloudflare Agent strict type-check & bundle check
   cd "E:\dotNET projects\cloudflare-agent"
   npm run typecheck
   npx wrangler deploy --dry-run
   ```
