/*
 * File: Program.cs
 * Purpose:
 *   Application composition root and HTTP middleware pipeline entry point for ThreatLens.Api.
 * Responsibilities:
 *   - Registers MVC controllers, OpenAPI metadata, application services, EF Core/Identity,
 *     JWT Bearer authentication, and global ProblemDetails error handling.
 *   - Configures the HTTP request pipeline order (exception handling, dev OpenAPI, CORS,
 *     authentication, authorization, controller routing).
 *   - Invokes IdentitySeeder at startup to ensure required roles and default dev admin exist.
 * Inputs / Outputs & Key Dependencies:
 *   - Reads configuration from appsettings.json, appsettings.{Environment}.json,
 *     .NET User Secrets, and environment variables.
 *   - Calls ServiceCollectionExtensions, JwtAuthenticationExtensions, and IdentitySeeder.
 * Failure / Fallback Behavior:
 *   - Fails fast on startup if required JwtSettings fail DataAnnotation validation.
 *   - Unhandled request exceptions are routed through GlobalExceptionHandler via UseExceptionHandler().
 */

using Microsoft.AspNetCore.Identity;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Microsoft.EntityFrameworkCore;
using ThreatLens.Api.Data;
using ThreatLens.Api.Services;
using ThreatLens.Api.Infrastructure;

namespace ThreatLens.Api
{
    public class Program
    {
        public static async Task Main(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);

           
            builder.Services.AddControllers();
            // Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
            builder.Services.AddOpenApi();

            builder.Services
               .AddApplicationServices(builder.Configuration)
               .AddJwtAuthentication(builder.Configuration, builder.Environment)
               .AddErrorHandling();


            var app = builder.Build();

            app.UseExceptionHandler();

            // Configure the HTTP request pipeline.
            if (app.Environment.IsDevelopment())
            {
                app.MapOpenApi();
            }

            //app.UseHttpsRedirection();

            app.UseCors(ServiceCollectionExtensions.FrontendCorsPolicy);

            app.UseAuthentication();
            app.UseAuthorization();


            app.MapControllers();

            await IdentitySeeder.SeedAdminAsync(app.Services);

            await app.RunAsync();
        }
    }
}
