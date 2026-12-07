/*
 * File: Infrastructure/ServiceCollectionExtensions.cs
 * Purpose:
 *   Centralizes Dependency Injection (DI) registrations for ThreatLens application services,
 *   typed external HTTP clients, EF Core/Identity, CORS policy, and error handling.
 * Responsibilities:
 *   - Configures typed HttpClients with explicit base URLs and timeouts for VirusTotalService (15s),
 *     OtxService (10s), and ComparisonAgentClient (30s).
 *   - Registers scoped domain services (ScanService, ComparisonService, IAuthService/AuthService,
 *     AdminUserService), ThreatLensContext (SQL Server), and ASP.NET Core Identity Core with roles.
 *   - Provides extension helpers for CORS policy registration and GlobalExceptionHandler/ProblemDetails.
 * Inputs / Outputs & Key Dependencies:
 *   - Reads ConnectionStrings:DefaultConnectionString, AlienVaultOtx:BaseUrl, CloudflareAgent:BaseUrl,
 *     and Cors:AllowedOrigins from IConfiguration.
 *   - Invoked by Program.cs during WebApplicationBuilder setup.
 * Failure / Fallback Behavior:
 *   - Falls back to default BaseUrls (OTX v1 and http://127.0.0.1:8787/) if optional URL keys are omitted.
 */

using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using ThreatLens.Api.Data;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Infrastructure
{
    /// <summary>
    /// Extension methods registering ThreatLens services, typed HTTP clients, persistence, and error handling.
    /// </summary>
    public static class ServiceCollectionExtensions
    {
        /// <summary>
        /// Registers typed external API clients, scoped domain services, SQL Server DbContext, and Identity stores.
        /// </summary>
        public static IServiceCollection AddApplicationServices(
            this IServiceCollection services,
            IConfiguration configuration)
        {
            services.AddHttpClient<VirusTotalService>(client =>
            {
                client.BaseAddress = new Uri("https://www.virustotal.com/api/v3/");
                client.Timeout = TimeSpan.FromSeconds(15);  
            });

            var otxBaseUrl = (configuration["AlienVaultOtx:BaseUrl"] ?? "https://otx.alienvault.com/api/v1/").TrimEnd('/') + "/";
            services.AddHttpClient<OtxService>(client =>
            {
                client.BaseAddress = new Uri(otxBaseUrl);
                client.Timeout = TimeSpan.FromSeconds(10);
            });

            var agentBaseUrl = (configuration["CloudflareAgent:BaseUrl"] ?? "http://127.0.0.1:8787/").TrimEnd('/') + "/";
            services.AddHttpClient<ComparisonAgentClient>(client =>
            {
                client.BaseAddress = new Uri(agentBaseUrl);
                client.Timeout = TimeSpan.FromSeconds(30);
            });

            services.AddScoped<ScanService>();
            services.AddScoped<ComparisonService>();
            services.AddScoped<IAuthService, AuthService>();
            services.AddScoped<AdminUserService>();

            services.AddDbContext<ThreatLensContext>(options =>
                options.UseSqlServer(configuration.GetConnectionString("DefaultConnectionString")));

            services
                .AddIdentityCore<ApplicationUser>()
                .AddRoles<IdentityRole>()  
                .AddEntityFrameworkStores<ThreatLensContext>();

            return services;
        }

        public const string FrontendCorsPolicy = "Frontend";

        public static IServiceCollection AddCorsPolicy(
            this IServiceCollection services,
            IConfiguration configuration)
        {
            
            var origins = configuration
                .GetSection("Cors:AllowedOrigins")
                .Get<string[]>() ?? Array.Empty<string>();

            services.AddCors(options =>
            {
                options.AddPolicy(FrontendCorsPolicy, policy =>
                    policy
                        .WithOrigins(origins)  
                        .AllowAnyHeader()       
                        .AllowAnyMethod());     
            });

            return services;
        }
        public static IServiceCollection AddErrorHandling(this IServiceCollection services)
        {
            services.AddExceptionHandler<GlobalExceptionHandler>();
            services.AddProblemDetails();

            return services;
        }
    }
}

