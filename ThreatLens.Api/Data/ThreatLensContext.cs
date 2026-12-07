/*
 * File: Data/ThreatLensContext.cs
 * Purpose:
 *   Primary Entity Framework Core DbContext mapping ThreatLens domain tables and ASP.NET Core
 *   Identity tables to MS SQL Server (database ThreadLensDB).
 * Responsibilities:
 *   - Exposes DbSets for Scans, DomainScans, IpScans, OtxScans, and ScanComparisonReports.
 *   - Enforces relational schema rules in OnModelCreating: string conversion for TargetType,
 *     1:1 shared-PK relationships keyed on ScanId, cascade deletes from ApplicationUser -> Scan
 *     -> child scan/report tables, column length constraints, and the (UserId, CreatedAtUtc) index.
 * Inputs / Outputs & Key Dependencies:
 *   - Configured with SQL Server connection string "DefaultConnectionString" in ServiceCollectionExtensions.
 *   - Used by ScanService, ComparisonService, and ASP.NET Core Identity stores.
 * Failure / Fallback Behavior:
 *   - Database connectivity or constraint errors propagate to GlobalExceptionHandler (HTTP 500 ProblemDetails).
 */

using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using ThreatLens.Api.Models;
namespace ThreatLens.Api.Data
{
    /// <summary>
    /// EF Core database context combining ASP.NET Core Identity with ThreatLens scan and comparison tables.
    /// </summary>
    public class ThreatLensContext : IdentityDbContext<ApplicationUser>
    {
        public ThreatLensContext(DbContextOptions<ThreatLensContext> options) : base(options) { }

        public DbSet<Scan> Scans { get; set; }
        public DbSet<DomainScan> DomainScans { get; set; }
        public DbSet<IpScan> IpScans { get; set; }
        public DbSet<OtxScan> OtxScans { get; set; }
        public DbSet<ScanComparisonReport> ScanComparisonReports { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            

            modelBuilder.Entity<Scan>(entity =>
            { 
                entity.HasOne<ApplicationUser>()
                .WithMany()
                .HasForeignKey(s => s.UserId)
                .IsRequired()
                .OnDelete(DeleteBehavior.Cascade); // deleting a user deletes their scans


                entity.Property(s => s.TargetType)
                    .HasConversion<string>()
                    .HasMaxLength(20);


                entity.HasOne(s => s.DomainScan)
                        .WithOne(d => d.Scan)
                        .HasForeignKey<DomainScan>(d => d.ScanId)
                        .OnDelete(DeleteBehavior.Cascade);



                entity.HasOne(s => s.IpScan)
                        .WithOne(i => i.Scan)
                        .HasForeignKey<IpScan>(i => i.ScanId)
                        .OnDelete(DeleteBehavior.Cascade);

                entity.HasOne(s => s.OtxScan)
                        .WithOne(o => o.Scan)
                        .HasForeignKey<OtxScan>(o => o.ScanId)
                        .OnDelete(DeleteBehavior.Cascade);

                entity.HasOne(s => s.ComparisonReport)
                        .WithOne(c => c.Scan)
                        .HasForeignKey<ScanComparisonReport>(c => c.ScanId)
                        .OnDelete(DeleteBehavior.Cascade);

                entity.HasIndex(s => new { s.UserId, s.CreatedAtUtc });
            });

            modelBuilder.Entity<DomainScan>().HasKey(d => d.ScanId);
            modelBuilder.Entity<IpScan>().HasKey(i => i.ScanId);

            modelBuilder.Entity<OtxScan>(entity =>
            {
                entity.HasKey(o => o.ScanId);
                entity.Property(o => o.Status).HasMaxLength(32).IsRequired();
                entity.Property(o => o.ErrorMessage).HasMaxLength(500);
                entity.Property(o => o.IndicatorType).HasMaxLength(16).IsRequired();
                entity.Property(o => o.CountryCode).HasMaxLength(16);
                entity.Property(o => o.Asn).HasMaxLength(64);
                entity.Property(o => o.DerivedVerdict).HasMaxLength(32).IsRequired();
            });

            modelBuilder.Entity<ScanComparisonReport>(entity =>
            {
                entity.HasKey(c => c.ScanId);
                entity.Property(c => c.Verdict).HasMaxLength(32).IsRequired();
                entity.Property(c => c.ExecutiveSummary).HasMaxLength(2000).IsRequired();
                entity.Property(c => c.GenerationMode).HasMaxLength(32).IsRequired();
                entity.Property(c => c.ModelUsed).HasMaxLength(128);
                entity.Property(c => c.ReportJson).IsRequired();
            });
        }
    }
}
