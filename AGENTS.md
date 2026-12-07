# ThreatLens Workspace — Agent Guide

This workspace contains the ThreatLens threat-intelligence platform and its upcoming Cloudflare Agent integration:

- `ThreatLens.Api/` — ASP.NET Core (`.NET 10`) REST API backed by SQL Server (EF Core + ASP.NET Core Identity + JWT auth) and VirusTotal API v3.
- `ThreatLens.ui/` — React 19 + Vite 8 + TypeScript + Tailwind CSS v4 SPA.
- `cloudflare-agent/` — *(Isolated subfolder for upcoming Cloudflare Agent / Worker code.)*

---

## 1. ThreatLens.Api (`.NET 10` Web API)

### Structure
- `ThreatLens.Api.csproj` / `ThreatLens.Api.slnx` — `net10.0`, `<Nullable>enable</Nullable>`, `<ImplicitUsings>enable</ImplicitUsings>`, SQL Server EF Core 10, ASP.NET Core Identity, JWT Bearer, OpenAPI (`Microsoft.AspNetCore.OpenApi`).
- `Program.cs` — Registers controllers, OpenAPI, DI extensions (`AddApplicationServices`, `AddJwtAuthentication`, `AddErrorHandling`), middleware (`UseExceptionHandler`, dev `MapOpenApi`, `UseCors`, `UseAuthentication`, `UseAuthorization`, `MapControllers`), and startup seeding (`IdentitySeeder.SeedAdminAsync`).
- `Controllers/` — HTTP endpoints: `AuthController`, `ScansController`, `AdminScansController`, `AdminUsersController`, `ProfileController` (plus template `WeatherForecastController`).
- `Services/` — Business logic & external integrations: `ScanService` (also declares `AdminScanItem` record), `VirusTotalService`, `VirusTotalException`, `TargetValidator`, `AuthService` / `IAuthService`, `AdminUserService`, `JwtSettings`.
- `DTOs/` — Request/response contracts and static extension mappers (`ScanMappings.cs`).
- `Models/` — Domain & Identity entities (`Scan`, `DomainScan`, `IpScan`, `TargetType`, `ApplicationUser`, `AppRoles`) and VirusTotal deserialization models under `Models/VirusTotal/`.
- `Data/ThreatLensContext.cs` — `IdentityDbContext<ApplicationUser>` with `DbSet`s `Scans`, `DomainScans`, `IpScans`.
  - `Scan.TargetType` is stored as a string (`max 20`).
  - `DomainScan` and `IpScan` use shared primary key `ScanId` (1:1 with `Scan`, cascade delete).
  - Deleting an `ApplicationUser` cascades to their `Scan` records.
  - Composite index on `Scan (UserId, CreatedAtUtc)`.
- `Infrastructure/` — `ServiceCollectionExtensions`, `JwtAuthenticationExtensions`, `GlobalExceptionHandler`, `IdentitySeeder`.
- `Migrations/` — EF Core migrations targeting SQL Server database `ThreadLensDB`.

### Existing Endpoints

#### Authentication (`api/auth` — anonymous)
| Method | Route | Request Body | Response / Notes |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | `RegisterRequestDto` (`email`, `password`) | Creates `ApplicationUser`, assigns `Guest` role. Returns `200 { message }` or `400 IdentityError[]`. |
| `POST` | `/api/auth/jwt-login` | `JwtLoginRequestDto` (`email`, `password`) | Checks lockout & password; issues HMAC-SHA256 JWT with `NameIdentifier`, `Email`, `sub`, `jti`, and `Role` claims. Returns `200 { accessToken, tokenType: "Bearer", expiresIn: 1800 }` or `401 { message }`. |

#### Scans (`api/scans` — `[Authorize]`, scoped to authenticated user)
| Method | Route | Request Body | Response / Notes |
| --- | --- | --- | --- |
| `GET` | `/api/scans` | — | `200 List<ScanResponseDto>` ordered by `CreatedAtUtc` descending. |
| `GET` | `/api/scans/{id}` | — | `200 ScanDetailDto` (includes `domain` or `ip` details) or `404`. |
| `POST` | `/api/scans` | `CreateScanDto` (`target`) | Validates IP/domain via `TargetValidator`, queries VirusTotal v3, persists `Scan` + `DomainScan`/`IpScan`. Returns `200 ScanDetailDto` or `400` on invalid target. |
| `DELETE` | `/api/scans/{id}` | — | Deletes caller-owned scan. Returns `204` or `404`. |

#### Profile (`api/profile` — `[Authorize]`)
| Method | Route | Request Body | Response / Notes |
| --- | --- | --- | --- |
| `GET` | `/api/profile` | — | `200 { email, profilePictureUrl }`. |
| `PUT` | `/api/profile/picture` | `UpdatePictureDto` (`pictureUrl`) | Updates `ApplicationUser.ProfilePictureUrl`. Returns `200 { profilePictureUrl }`. |
| `DELETE` | `/api/profile` | — | Deletes authenticated user's account (cascades scans). Returns `204`. |

#### Admin Scans (`api/admin/scans` — `[Authorize(Roles = "Admin")]`)
| Method | Route | Request Body | Response / Notes |
| --- | --- | --- | --- |
| `GET` | `/api/admin/scans` | — | `200 List<AdminScanDto>` across all users (joined with user email). |
| `GET` | `/api/admin/scans/{id}` | — | `200 AdminScanDetailDto` or `404`. |

#### Admin Users (`api/admin/users` — `[Authorize(Roles = "Admin")]`)
| Method | Route | Request Body | Response / Notes |
| --- | --- | --- | --- |
| `GET` | `/api/admin/users` | — | `200 List<UserDto>` (`id`, `email`, `roles`, `profilePictureUrl`). |
| `PUT` | `/api/admin/users/{id}/role` | `ChangeRoleDto` (`newRole`) | Replaces user's roles with `Admin`, `User`, or `Guest`. Blocks self-role changes. |
| `DELETE` | `/api/admin/users/{id}` | — | Deletes target user. Blocks self-deletion. Returns `204`. |

*(Template endpoint `GET /WeatherForecast` also exists in `WeatherForecastController.cs`.)*

### DTOs & Mapping Conventions
- `CreateScanDto` (`[Required] Target`), `RegisterRequestDto` (`[Required, EmailAddress] Email`, `[Required] Password`), `JwtLoginRequestDto`, `ChangeRoleDto` (`NewRole`), `UpdatePictureDto` (`PictureUrl`), `UserDto`.
- Scan response hierarchy (mapped via `DTOs/ScanMappings.cs`):
  - `ScanResponseDto`: `Id`, `Target`, `TargetType` (string), `CreatedAt` (mapped from `Scan.CreatedAtUtc`), `Reputation`, `MaliciousDetections`, `SuspiciousDetections`, `HarmlessDetections`, `UndetectedDetections`.
  - `ScanDetailDto : ScanResponseDto`: adds `Domain` (`DomainScanDto?`: `Registrar`, `Tld`, `CreationDateUtc`) and `Ip` (`IpScanDto?`: `Country`, `AsOwner`, `Asn`, `Network`).
  - `AdminScanDto : ScanResponseDto`: adds `UserId`, `UserEmail`.
  - `AdminScanDetailDto : ScanDetailDto`: adds `UserId`, `UserEmail`.

### External API Client Pattern (`VirusTotalService`)
- Registered as a typed `HttpClient` in `ServiceCollectionExtensions.AddApplicationServices` with `BaseAddress = https://www.virustotal.com/api/v3/` and `Timeout = 15s`.
- Uses per-request `HttpRequestMessage` with `x-apikey` header from `IConfiguration["VirusTotal:ApiKey"]` and `Uri.EscapeDataString` for path parameters (`ip_addresses/{ip}`, `domains/{domain}`).
- Deserializes JSON responses into `Models/VirusTotal/*` classes annotated with `[JsonPropertyName]`.
- Translates upstream failures into `VirusTotalException(message, statusCode)`:
  - `TaskCanceledException` -> `504`
  - `HttpRequestException` / invalid or empty JSON / other non-success -> `502`
  - `404 NotFound` -> `422` ("No report is available for this target.")
  - `429 TooManyRequests` -> `429`
- `GlobalExceptionHandler` (`IExceptionHandler`) converts `VirusTotalException` into `application/problem+json` (`ProblemDetails`) with its mapped status/title, and catches all other unhandled exceptions as generic `500` without leaking internal exception details.
- Follow this same typed `HttpClient` + explicit timeout + custom exception + `ProblemDetails` pattern for any future external HTTP clients.

### Configuration & Secrets Handling
- `appsettings.json` holds non-secret local defaults only:
  - `ConnectionStrings:DefaultConnectionString` (SQL Server `ThreadLensDB`)
  - `Jwt:Issuer` (`https://localhost:5116`), `Jwt:Audience` (`User`)
  - `Cors:AllowedOrigins` (`["http://localhost:5173"]`)
- Secrets are loaded via .NET User Secrets (`<UserSecretsId>c0b87eff-52da-4cd3-8907-242e57d8e4a5</UserSecretsId>`) or environment variables:
  - `Jwt:SecretKey` — required, minimum 32 characters (validated on startup via `Options<JwtSettings>` + `ValidateDataAnnotations().ValidateOnStart()`).
  - `Jwt:ExpiryMinutes` — optional (`1–1440`, default `30`).
  - `VirusTotal:ApiKey` — required for scan requests.
- **Note on CORS:** `Program.cs` calls `app.UseCors(ServiceCollectionExtensions.FrontendCorsPolicy)` while `AddCorsPolicy` in `ServiceCollectionExtensions` is not currently chained during service registration. Local dev relies on Vite's `/api` proxy; if adding direct cross-origin callers, ensure `AddCorsPolicy` is registered properly.
- **Note on Seeder:** `IdentitySeeder.SeedAdminAsync` seeds roles (`Admin`, `User`, `Guest`) and a local dev admin account on startup. Do not replicate hardcoded credentials in any new code.

### Build, Run & Database Commands
Run inside `ThreatLens.Api/`:
```powershell
dotnet restore
dotnet build
dotnet run --launch-profile http      # http://localhost:5116
dotnet run --launch-profile https     # https://localhost:7062;http://localhost:5116

# Local secrets (never commit to appsettings*.json)
dotnet user-secrets list
dotnet user-secrets set "Jwt:SecretKey" "<min-32-char-secret>"
dotnet user-secrets set "VirusTotal:ApiKey" "<virustotal-api-key>"

# EF Core migrations
dotnet ef database update
dotnet ef migrations add <MigrationName>
```

---

## 2. ThreatLens.ui (React + TypeScript + Tailwind CSS v4)

### Structure
- Stack: React `19`, Vite `8`, TypeScript `~6.0`, Tailwind CSS `v4` (`@tailwindcss/vite`, `@import "tailwindcss";` in `src/index.css`), `react-router-dom` `v7`, `axios`, `lucide-react`.
- Dark slate/cyan visual design (`bg-slate-950`, `bg-slate-900`, `border-slate-800`, `cyan-400`/`cyan-600` accents).
- `vite.config.ts` proxies `/api` -> `http://localhost:5116` (`changeOrigin: true`, `secure: false`).
- Source layout (`src/`):
  - `main.tsx` — Root entry rendering `<StrictMode><App /></StrictMode>`.
  - `App.tsx` — `AuthProvider`, `BrowserRouter`, sticky `Navbar`, `PublicRoute` (redirects logged-in users to `/dashboard`), `ProtectedRoute` (supports `adminOnly`), and routes:
    - `/` -> `LandingPage` (public marketing/entry page)
    - `/login` -> `LoginPage` (sign-in & registration toggle)
    - `/dashboard` -> `DashboardPage` (protected; shows `GuestRestrictionBanner` for `Guest` role; scan form + recent scan list with in-memory search, target-type, and date-range filters + delete)
    - `/scans/:id` -> `ScanDetailsPage` (protected; loads `/scans/:id`, renders `ScanResultCard` + delete)
    - `/profile` -> `ProfilePage` (protected; displays user info/role, base64 image upload `<= 2MB` via `PUT /api/profile/picture`, full-screen image preview modal, account deletion)
    - `/admin` -> `AdminPage` (admin-only; global scan audit table, supports `?user=` query param filter, in-memory filters, inline `ScanResultCard` inspection)
    - `/admin/users` -> `AdminUsersPage` (admin-only; user table, role updates, user deletion, user detail modal with per-user filtered scan list & inline `ScanResultCard`)
  - `components/`:
    - `ScanResultCard.tsx` — Reusable scan detail card (threat verdict badge, 5-stat detection grid, conditional Domain WHOIS panel, conditional IP/ASN panel).
    - `DateFilterDropdown.tsx` — Custom calendar & range dropdown (`Today`, `Last 7 Days`, `Last 30 Days`, `All Time`, masked `dd.mm.yyyy` inputs, Monday-first grid); exports `DateRangeValue`.
    - `GuestRestrictionBanner.tsx` — Info banner for `Guest` accounts on the dashboard.
  - `context/AuthContext.tsx` — Stores JWT in `localStorage` (`token`), decodes claims (`email`, `roles`, `isAdmin`, `isGuest`), fetches `/profile` for `profilePictureUrl`, and exposes `useAuth()`.

### API Client / Service Layer
- `src/api/client.ts` exports the shared Axios instance (`api`):
  - `baseURL: '/api'` (routed via Vite proxy in dev), `Content-Type: application/json`.
  - Request interceptor attaches `Authorization: Bearer <token>` from `localStorage`.
  - Response interceptor clears `localStorage` token and redirects to `/login` on `401` (except for `/auth/jwt-login` and `/auth/register`).
- All backend calls go through `src/api/client.ts`. If adding new service endpoints (e.g., Cloudflare Agent calls), keep them cleanly separated from existing `/api/*` ThreatLens calls.

### TypeScript Types & Compiler Settings
- `src/types/threatlens.ts` mirrors API DTOs: `DomainScanDto`, `IpScanDto`, `ScanResponseDto`, `ScanDetailDto`, `AdminScanDto`, `AdminScanDetailDto`, `AuthResponse`, `UserDto`.
- `tsconfig.app.json` and `tsconfig.node.json` enforce:
  - `verbatimModuleSyntax: true` (always use `import type` for type-only imports)
  - `erasableSyntaxOnly: true` (no enums/namespaces/parameter properties)
  - `noUnusedLocals: true`, `noUnusedParameters: true`, `noFallthroughCasesInSwitch: true`
- ESLint (`eslint.config.js`) runs `@eslint/js`, `typescript-eslint`, `react-hooks`, and `react-refresh`.

### Dev / Build / Lint Commands
Run inside `ThreatLens.ui/`:
```powershell
npm install
npm run dev       # Vite dev server on http://localhost:5173 (proxies /api -> :5116)
npm run build     # Type-check (tsc -b) + production bundle (vite build)
npm run lint      # ESLint across the project
npm run preview   # Preview built dist/ bundle
```

---

## 3. Project Guardrails

1. **Preserve Existing Scan Endpoints & UI Behavior**
   - Do not break, rename, or alter contracts (routes, methods, status codes, DTO field names, auth/role checks) for existing endpoints under `/api/auth`, `/api/scans`, `/api/profile`, `/api/admin/scans`, and `/api/admin/users`.
   - Do not regress existing UI routes, role-gating (`Admin` / `User` / `Guest`), scan submission/history/detail flows, filtering, or admin audit workflows.
   - Any integration with new features should be additive and backward-compatible.

2. **Never Hardcode API Keys or Secrets**
   - Never place API keys, JWT signing keys, Cloudflare tokens, AI/LLM keys, or credentials in source files, `appsettings.json`, `wrangler.toml`/`wrangler.jsonc`, or client-side bundles (`VITE_*` env vars are public—never store secrets there).
   - Use `dotnet user-secrets` / environment variables in `ThreatLens.Api`, and `.dev.vars` (gitignored) / `wrangler secret put` in `cloudflare-agent`.
   - Ensure any `.env*`, `.dev.vars`, or local credential files are covered by `.gitignore`.

3. **Keep TypeScript Strict**
   - Write all new and modified TypeScript (in both `ThreatLens.ui` and `cloudflare-agent`) to pass strict type-checking:
     - Enable `"strict": true` in `cloudflare-agent/tsconfig.json`.
     - Avoid `any` (use `unknown` with runtime narrowing/type guards instead).
     - Use `import type` for type-only imports (`verbatimModuleSyntax`) and stick to erasable syntax (`erasableSyntaxOnly`).
     - Keep explicit interfaces/types for all API and agent payloads.
   - Verify UI changes with `npm run build` (`tsc -b && vite build`) and `npm run lint` before finishing.

4. **Isolate Cloudflare Agent Code in `cloudflare-agent/`**
   - Place all Cloudflare Workers / Agents SDK code, `package.json`, `tsconfig.json`, `wrangler.jsonc` (or `wrangler.toml`), tests, and local `.dev.vars` inside `cloudflare-agent/` at the workspace root (`E:\dotNET projects\cloudflare-agent\`).
   - Do not add Cloudflare Worker packages, bindings, or Wrangler configs into `ThreatLens.Api/` or `ThreatLens.ui/`.
   - Communicate between `cloudflare-agent/` and `ThreatLens.Api` / `ThreatLens.ui` only through explicit, typed HTTP/WebSocket interfaces with configurable base URLs.
