using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ThreatLens.Api.Migrations
{
    /// <inheritdoc />
    public partial class AddOtxAndComparisonReportTables : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "OtxScans",
                columns: table => new
                {
                    ScanId = table.Column<int>(type: "int", nullable: false),
                    Status = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    ErrorMessage = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    IndicatorType = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                    PulseCount = table.Column<int>(type: "int", nullable: false),
                    Reputation = table.Column<int>(type: "int", nullable: true),
                    CountryCode = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: true),
                    Asn = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    DerivedVerdict = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    NormalizedJson = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    RawResponseJson = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    RetrievedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_OtxScans", x => x.ScanId);
                    table.ForeignKey(
                        name: "FK_OtxScans_Scans_ScanId",
                        column: x => x.ScanId,
                        principalTable: "Scans",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ScanComparisonReports",
                columns: table => new
                {
                    ScanId = table.Column<int>(type: "int", nullable: false),
                    Verdict = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    ConfidenceScore = table.Column<int>(type: "int", nullable: false),
                    ExecutiveSummary = table.Column<string>(type: "nvarchar(2000)", maxLength: 2000, nullable: false),
                    IsPartial = table.Column<bool>(type: "bit", nullable: false),
                    GenerationMode = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    ModelUsed = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    ReportJson = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    GeneratedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScanComparisonReports", x => x.ScanId);
                    table.ForeignKey(
                        name: "FK_ScanComparisonReports_Scans_ScanId",
                        column: x => x.ScanId,
                        principalTable: "Scans",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "OtxScans");

            migrationBuilder.DropTable(
                name: "ScanComparisonReports");
        }
    }
}
