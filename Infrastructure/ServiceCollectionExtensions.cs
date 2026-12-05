using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using ThreatLens.Api.Data;
using ThreatLens.Api.Models;
using ThreatLens.Api.Services;

namespace ThreatLens.Api.Infrastructure
{
    public static class ServiceCollectionExtensions
    {
        public static IServiceCollection AddApplicationServices(
            this IServiceCollection services,
            IConfiguration configuration)
        {
            services.AddHttpClient<VirusTotalService>(client =>
            {
                client.BaseAddress = new Uri("https://www.virustotal.com/api/v3/");
                client.Timeout = TimeSpan.FromSeconds(15);  
            });

            services.AddScoped<ScanService>();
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

