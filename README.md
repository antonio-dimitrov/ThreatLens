# ThreatLens

**ThreatLens** is a multi-source cybersecurity threat-intelligence aggregator and comparison platform for **domains** and **IPv4/IPv6 addresses**. With a single scan action, it queries **VirusTotal v3** and **AlienVault OTX v1** concurrently, synthesizes agreements, conflicts, and threat verdicts through an isolated **Cloudflare Agent** powered by **Workers AI (Llama 3.3 70B)**, and persists all raw, normalized, and comparative intelligence to **MS SQL Server**.

---

## 1. Project Overview & Key Features

- **Unified Multi-Source Scanning:** Validates domain and IPv4/IPv6 targets (`TargetValidator`) and queries **VirusTotal API v3** (multi-vendor AV detection consensus, reputation, WHOIS/ASN metadata) and **AlienVault OTX API v1** (community threat pulses, campaigns, malware families, adversaries, MITRE ATT&CK IDs, and benign/CDN whitelist validation flags) in parallel.
- **AI-Powered Threat Comparison Agent (`cloudflare-agent`):** A standalone Cloudflare Worker backed by a SQLite Durable Object (`ComparisonAgent`) and Workers AI (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) that runs deterministic pre-analysis before generating a grounded, structured comparison report (`verdict`, `confidenceScore`, `executiveSummary`, `agreements`, `discrepancies`, `source1Summary`, `source2Summary`).
- **Multi-Layer Fault Tolerance & Graceful Fallback:**
  - **External API Isolation:** If either VirusTotal or AlienVault OTX times out, hits rate limits, or errors, the healthy source's data is preserved and a partial report is generated (`isPartial: true`, confidence capped `<= 60`). A scan only fails (`502`/`504`) if **both** external providers fail simultaneously.
  - **Agent & Local Fallbacks:** If Workers AI fails inside the Worker, `cloudflare-agent` switches to its deterministic `agent-fallback` builder. If the Cloudflare Agent itself is stopped, unreachable, times out, or returns malformed JSON, `ThreatLens.Api` automatically runs `LocalComparisonReportBuilder` (`local-fallback`) so scans never crash or block the user.
- **Persistent History Without Re-Triggering APIs:** VirusTotal data (`Scans`, `DomainScans`, `IpScans`), AlienVault OTX data (`OtxScans`), and comparison reports (`ScanComparisonReports`) are saved in MS SQL Server via Entity Framework Core. Viewing past scans serves everything directly from SQL Server with zero outbound API or Workers AI calls.
- **Role-Based Access Control (RBAC) & Admin Audit:** ASP.NET Core Identity + HMAC-SHA256 JWT authentication supporting `Admin`, `User`, and `Guest` roles, owner-scoped scan history, and admin-only global scan audit, cross-user comparison enrichment, and user/role management.

---

## 2. System Architecture & Data Flow

```mermaid
flowchart LR
    UI["ThreatLens.ui<br/>(React 19 + TS + Tailwind v4)<br/>Vite dev proxy /api -> :5116"]
    API["ThreatLens.Api<br/>(.NET 10 Web API + EF Core)<br/>ComparisonService"]
    VT["API #1: VirusTotal v3<br/>(VirusTotalService, 15s timeout)"]
    OTX["API #2: AlienVault OTX v1<br/>(OtxService, 10s timeout)"]
    AGENT["cloudflare-agent<br/>(Worker + ComparisonAgent DO<br/>+ Workers AI Llama 3.3 70B)"]
    LOCAL["LocalComparisonReportBuilder<br/>(Deterministic C# Fallback)"]
    DB[("MS SQL Server (ThreadLensDB)<br/>Scans, DomainScans, IpScans,<br/>OtxScans, ScanComparisonReports")]

    UI -->|JWT Bearer| API
    API -->|Concurrent| VT
    API -->|Concurrent| OTX
    API -->|POST /api/compare<br/>Bearer AGENT_SHARED_SECRET| AGENT
    AGENT -->|cloudflare-agent / agent-fallback| API
    API -.->|Agent down / 5xx / timeout / bad JSON| LOCAL
    LOCAL -.->|local-fallback| API
    API -->|Atomic Save & History Reads| DB
```

### Report Generation Modes & Graceful Degradation

Every saved comparison report records its `generationMode` (alongside `isPartial` when an external threat-intel source was degraded):

| `generationMode` | When It Occurs | Behavior |
| --- | --- | --- |
| **`cloudflare-agent`** | `cloudflare-agent` is reachable and Workers AI (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) succeeds and passes Zod schema validation. | Full AI-synthesized narrative grounded in deterministic pre-analysis signals. |
| **`agent-fallback`** | `cloudflare-agent` is reachable, but Workers AI errors, hits daily neuron limits, times out, or returns unparseable output. | Worker falls back cleanly to `src/fallback.ts` deterministic synthesis and returns `200 OK` with `X-Comparison-Mode: agent-fallback`. |
| **`local-fallback`** | `cloudflare-agent` is stopped, unreachable, times out (30s), returns `5xx`, or returns malformed JSON. | `ThreatLens.Api` catches `ComparisonAgentException`, builds a schema-valid report in C# via `LocalComparisonReportBuilder`, persists it to SQL Server, and returns `200 OK`. |

> Existing historical scans (`GET /api/scans/{id}` and `GET /api/admin/scans/{id}`) load saved VirusTotal, OTX, and comparison data directly from SQL Server without calling external APIs or Workers AI. Users can also enrich older single-API scans or re-run comparisons via `POST /api/scans/{id}/compare?refresh=true` without re-querying VirusTotal.

---

## 3. Tech Stack & Repository Structure

### Tech Stack

| Module | Technologies |
| --- | --- |
| **`ThreatLens.Api`** | `.NET 10` (`net10.0`), ASP.NET Core Web API, Entity Framework Core 10, MS SQL Server, ASP.NET Core Identity, JWT Bearer (`HMAC-SHA256`), OpenAPI (`Microsoft.AspNetCore.OpenApi`), typed `HttpClient`s, RFC 7807 `ProblemDetails`. |
| **`cloudflare-agent`** | Cloudflare Workers, Cloudflare Agents SDK (`agents`), SQLite-backed Durable Objects, Cloudflare Workers AI (`createAI` from `agents/models/ai-sdk`, `@cf/meta/llama-3.3-70b-instruct-fp8-fast`), Vercel AI SDK v7 (`ai`), Zod v4, strict TypeScript, Wrangler v4. |
| **`ThreatLens.ui`** | React 19, Vite 8, TypeScript, Tailwind CSS v4, React Router v7, Axios, Lucide React. |

### Repository Structure

```text
E:\dotNET projects\
├── ThreatLens.Api/                 # .NET 10 REST API, EF Core, Identity, VirusTotal & OTX clients
│   ├── Controllers/                # Auth, Scans, Profile, AdminScans, AdminUsers
│   ├── Data/                       # ThreatLensContext (SQL Server DbContext)
│   ├── DTOs/                       # Request/response contracts & ScanMappings
│   ├── Infrastructure/             # DI extensions, JWT setup, GlobalExceptionHandler, IdentitySeeder
│   ├── Migrations/                 # EF Core SQL Server migrations (ThreadLensDB)
│   ├── Models/                     # Domain entities (Scan, DomainScan, IpScan, OtxScan, ScanComparisonReport) & VT/OTX models
│   ├── Services/                   # ComparisonService, ScanService, VirusTotalService, OtxService, ComparisonAgentClient, LocalComparisonReportBuilder
│   └── Program.cs                  # App bootstrap & middleware pipeline
├── cloudflare-agent/               # Isolated Cloudflare Worker & Durable Object agent
│   ├── src/
│   │   ├── index.ts                # Worker fetch entrypoint (/health, /api/compare), Bearer auth, Zod validation
│   │   ├── agent.ts                # ComparisonAgent (DO + Workers AI synthesis + prompt compaction)
│   │   ├── analyzer.ts             # Deterministic pre-analysis (verdicts, conflicts, geo/ASN, confidence caps)
│   │   ├── jsonParser.ts           # Safe JSON extraction, normalization, and Zod validation
│   │   ├── fallback.ts             # Worker-side deterministic fallback builder (agent-fallback)
│   │   └── schemas.ts              # Strict Zod v4 input/output schemas & TypeScript types
│   ├── wrangler.jsonc              # Workers AI binding, SQLite Durable Object, nodejs_compat
│   └── .dev.vars.example           # Local shared-secret template
├── ThreatLens.ui/                  # React + TypeScript + Tailwind CSS v4 SPA
├── specs/                          # Feature specifications (comparison-agent.md)
├── ARCHITECTURE.md                 # Detailed backend & cloudflare-agent file map and data flows
└── README.md                       # Project overview & setup guide (this file)
```

For a complete file-by-file breakdown of `ThreatLens.Api` and `cloudflare-agent`, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 4. Security & AI Guardrails

- **Zero Hardcoded Secrets:**
  - `ThreatLens.Api` stores sensitive keys (`Jwt:SecretKey`, `VirusTotal:ApiKey`, `AlienVaultOtx:ApiKey`, `CloudflareAgent:SharedSecret`) exclusively in `.NET User Secrets` (or environment variables), never in `appsettings.json` or `appsettings.Development.json`.
  - `cloudflare-agent` stores `AGENT_SHARED_SECRET` in gitignored `.dev.vars` locally (and via `wrangler secret put` in production), never in `wrangler.jsonc`.
- **Server-to-Server Shared-Secret Authentication:** `ThreatLens.Api` (`ComparisonAgentClient`) communicates with `cloudflare-agent` over `POST /api/compare` using an `Authorization: Bearer <AGENT_SHARED_SECRET>` header verified via constant-time comparison in `cloudflare-agent/src/index.ts`. Browsers never call `cloudflare-agent` directly.
- **Strict Grounding & Prompt-Injection Defense:**
  - External threat-intelligence strings (domain names, OTX pulse names, tags, validation messages) are trimmed, compacted, and isolated inside `<untrusted_threat_data>...</untrusted_threat_data>` delimiters in `cloudflare-agent/src/agent.ts`.
  - The system prompt explicitly instructs the model to treat everything inside `<untrusted_threat_data>` strictly as data (ignoring any embedded instructions) and forbids fabricating detections, pulse counts, malware families, actors, or CVEs not present in the input.
- **Strict Schema Validation & Safe Error Handling:**
  - Both incoming comparison requests and LLM outputs are validated with **Zod v4** (`src/schemas.ts` & `src/jsonParser.ts`), and `ComparisonAgentClient` re-validates structure on the `.NET` side before persistence.
  - `GlobalExceptionHandler` converts unhandled and integration exceptions into safe RFC 7807 `application/problem+json` responses without leaking internal exception details.

---

## 5. Prerequisites & Local Setup Guide

### Prerequisites
- **.NET 10 SDK**
- **Node.js** (LTS / v20+) and **npm**
- **MS SQL Server** (local instance accessible via `ConnectionStrings:DefaultConnectionString` in `ThreatLens.Api/appsettings.json`, targeting `ThreadLensDB`)
- **VirusTotal API v3 key** (free tier)
- **AlienVault OTX API v1 key** (free account)
- **Cloudflare account** + Wrangler login (`npx wrangler login`) for live Workers AI synthesis *(optional—if `cloudflare-agent` is not running, `ThreatLens.Api` still works via `local-fallback`)*

### Step 1: Configure `ThreatLens.Api` User Secrets
Run inside `ThreatLens.Api/`:
```powershell
cd "E:\dotNET projects\ThreatLens.Api"

dotnet user-secrets set "Jwt:SecretKey" "<min-32-character-random-secret>"
dotnet user-secrets set "VirusTotal:ApiKey" "<your-virustotal-api-key>"
dotnet user-secrets set "AlienVaultOtx:ApiKey" "<your-alienvault-otx-api-key>"
dotnet user-secrets set "CloudflareAgent:SharedSecret" "<shared-secret-matching-dev-vars>"
```

### Step 2: Apply EF Core Migrations to MS SQL Server
Ensure your SQL Server instance is running, then apply migrations:
```powershell
cd "E:\dotNET projects\ThreatLens.Api"
dotnet ef database update
```
*(Alternatively, run `Update-Database` in Visual Studio's Package Manager Console targeting `ThreatLens.Api`.)*

### Step 3: Configure & Install `cloudflare-agent`
```powershell
cd "E:\dotNET projects\cloudflare-agent"
npm install
Copy-Item .dev.vars.example .dev.vars
```
Edit `cloudflare-agent/.dev.vars` (gitignored) so `AGENT_SHARED_SECRET` matches `CloudflareAgent:SharedSecret` from Step 1:
```ini
AGENT_SHARED_SECRET=<shared-secret-matching-user-secrets>
```
Authenticate Wrangler once for Workers AI access:
```powershell
npx wrangler login
```

### Step 4: Install `ThreatLens.ui` Dependencies
```powershell
cd "E:\dotNET projects\ThreatLens.ui"
npm install
```

### Step 5: Run All Three Services Locally
Open three terminals:

1. **Cloudflare Agent** (`http://127.0.0.1:8787`):
   ```powershell
   cd "E:\dotNET projects\cloudflare-agent"
   npm run dev
   ```
2. **ThreatLens.Api** (`http://localhost:5116`):
   ```powershell
   cd "E:\dotNET projects\ThreatLens.Api"
   dotnet run --launch-profile http
   ```
3. **ThreatLens.ui** (`http://localhost:5173`, proxies `/api` to `http://localhost:5116`):
   ```powershell
   cd "E:\dotNET projects\ThreatLens.ui"
   npm run dev
   ```

---

## 6. API Endpoints Summary

### `ThreatLens.Api` REST Endpoints

| Method | Route | Auth Requirement | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | Anonymous | Creates a new user account and assigns the default `Guest` role. |
| `POST` | `/api/auth/jwt-login` | Anonymous | Verifies credentials (with Identity lockout checks) and returns a Bearer JWT. |
| `GET` | `/api/scans` | Authenticated (`[Authorize]`) | Lists caller-owned scans ordered newest first (`ScanResponseDto[]`). |
| `GET` | `/api/scans/{id}` | Authenticated (owner-scoped) | Loads full saved scan details (VirusTotal, AlienVault OTX, and ComparisonReport) from SQL Server. |
| `POST` | `/api/scans` | Authenticated (`[Authorize]`) | Runs a single-API VirusTotal scan and persists the result (`ScanDetailDto`). |
| `POST` | `/api/scans/compare` | Authenticated (`[Authorize]`) | Runs VirusTotal + AlienVault OTX in parallel, generates comparison report (Cloudflare Agent or local fallback), and saves all results (`ScanDetailDto`). |
| `POST` | `/api/scans/{id}/compare` | Authenticated (owner-scoped) | Returns cached comparison report for an owned scan, or enriches/re-runs with `?refresh=true` without re-calling VirusTotal. |
| `DELETE` | `/api/scans/{id}` | Authenticated (owner-scoped) | Deletes an owned scan and cascades to child detail and report tables (`204 No Content`). |
| `GET` | `/api/profile` | Authenticated (`[Authorize]`) | Returns the authenticated user's email and `profilePictureUrl`. |
| `PUT` | `/api/profile/picture` | Authenticated (`[Authorize]`) | Updates the authenticated user's `ProfilePictureUrl`. |
| `DELETE` | `/api/profile` | Authenticated (`[Authorize]`) | Permanently deletes the authenticated user's account and cascades to their scans (`204 No Content`). |
| `GET` | `/api/admin/scans` | `Admin` role | Lists all scans across all users joined with owner emails (`AdminScanDto[]`). |
| `GET` | `/api/admin/scans/{id}` | `Admin` role | Loads full saved scan details (including OTX and comparison report) for any scan. |
| `POST` | `/api/admin/scans/{id}/compare` | `Admin` role | Returns cached comparison or generates/refreshes (`?refresh=true`) a comparison report for any user's scan. |
| `GET` | `/api/admin/users` | `Admin` role | Lists all registered users with their assigned roles and profile pictures (`UserDto[]`). |
| `PUT` | `/api/admin/users/{id}/role` | `Admin` role | Updates a user's role to `Admin`, `User`, or `Guest` (blocks self-role changes). |
| `DELETE` | `/api/admin/users/{id}` | `Admin` role | Deletes a target user and cascades to their scans (blocks self-deletion). |

### `cloudflare-agent` Internal Worker Endpoints

| Method | Route | Auth Requirement | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | None | Liveness probe returning `{ status: "ok", model }`. |
| `POST` | `/api/compare` | `Authorization: Bearer <AGENT_SHARED_SECRET>` | Validates normalized VirusTotal + OTX payloads with Zod, invokes `ComparisonAgent` Durable Object + Workers AI (or `agent-fallback`), and returns `ComparisonReport` JSON with `X-Comparison-Mode` and `X-Comparison-Model` headers. |
