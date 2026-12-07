/*
 * File: Infrastructure/JwtAuthenticationExtensions.cs
 * Purpose:
 *   Configures and validates JWT Bearer authentication and authorization services for ThreatLens.Api.
 * Responsibilities:
 *   - Binds and validates JwtSettings at startup using DataAnnotations (ValidateOnStart).
 *   - Registers HMAC-SHA256 TokenValidationParameters (issuer, audience, lifetime with 30s clock skew,
 *     and symmetric signing key).
 *   - Adds development-only diagnostics (X-JWT-Error header and warning logs on auth challenges).
 * Inputs / Outputs & Key Dependencies:
 *   - Reads Jwt:Issuer, Jwt:Audience, Jwt:ExpiryMinutes, and secret Jwt:SecretKey (User Secrets/env).
 *   - Depends on Services/JwtSettings.cs; invoked by Program.cs.
 * Failure / Fallback Behavior:
 *   - Throws InvalidOperationException or OptionsValidationException at startup if Jwt settings are missing or invalid.
 *   - Invalid or expired bearer tokens result in HTTP 401 Unauthorized responses.
 */

using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Infrastructure
{
    /// <summary>
    /// Extension methods for configuring JWT Bearer authentication and authorization.
    /// </summary>
    public static class JwtAuthenticationExtensions
    {

        /// <summary>
        /// Binds JwtSettings with startup validation and registers JWT Bearer authentication middleware.
        /// </summary>
        public static IServiceCollection AddJwtAuthentication(
           this IServiceCollection services,
           IConfiguration configuration,
           IHostEnvironment environment)
        {
            services.AddOptions<JwtSettings>()
                .Bind(configuration.GetSection(JwtSettings.SectionName))
                .ValidateDataAnnotations()
                .ValidateOnStart();

            var jwt = configuration.GetSection(JwtSettings.SectionName).Get<JwtSettings>()
                ?? throw new InvalidOperationException("Jwt section is missing.");

            services
                .AddAuthentication(options =>
                {
                    options.DefaultScheme = JwtBearerDefaults.AuthenticationScheme;
                    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
                    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
                })
                .AddJwtBearer(options =>
                {
                    options.TokenValidationParameters = new TokenValidationParameters
                    {
                        ValidateIssuer = true,
                        ValidIssuer = jwt.Issuer,

                        ValidateAudience = true,
                        ValidAudience = jwt.Audience,

                        ValidateLifetime = true,
                        ClockSkew = TimeSpan.FromSeconds(30),  

                        ValidateIssuerSigningKey = true,
                        IssuerSigningKey = new SymmetricSecurityKey(
                            Encoding.UTF8.GetBytes(jwt.SecretKey))
                    };

                    if (environment.IsDevelopment())
                    {
                        options.Events = new JwtBearerEvents
                        {
                            OnAuthenticationFailed = context =>
                            {
                                context.Response.Headers["X-JWT-Error"] =
                                    context.Exception.GetType().Name;
                                return Task.CompletedTask;
                            },

                            OnChallenge = context =>
                            {
                                var logger = context.HttpContext.RequestServices
                                    .GetRequiredService<ILogger<Program>>();

                                logger.LogWarning(
                                    "JWT challenge: {Error} - {Description}",
                                    context.Error,
                                    context.ErrorDescription);

                                return Task.CompletedTask;
                            }
                        };
                    }
                });

            services.AddAuthorization();

            return services;
        }
    }
}
