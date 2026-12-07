/*
 * File: WeatherForecast.cs
 * Purpose:
 *   Default ASP.NET Core Web API template model retained from initial project scaffolding.
 * Responsibilities:
 *   - Represents a sample weather forecast record returned by WeatherForecastController.
 * Inputs / Outputs & Key Dependencies:
 *   - Consumed solely by Controllers/WeatherForecastController.cs; not used by ThreatLens domain flows.
 * Failure / Fallback Behavior:
 *   - None (plain data model).
 */

namespace ThreatLens.Api
{
    public class WeatherForecast
    {
        public DateOnly Date { get; set; }

        public int TemperatureC { get; set; }

        public int TemperatureF => 32 + (int)(TemperatureC / 0.5556);

        public string? Summary { get; set; }
    }
}
