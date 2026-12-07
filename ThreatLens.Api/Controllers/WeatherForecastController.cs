/*
 * File: Controllers/WeatherForecastController.cs
 * Purpose:
 *   Default ASP.NET Core Web API template controller retained from initial project scaffolding.
 * Responsibilities:
 *   - Serves GET /WeatherForecast returning five randomly generated WeatherForecast entries.
 * Inputs / Outputs & Key Dependencies:
 *   - Depends only on WeatherForecast.cs; unused by ThreatLens business workflows.
 * Failure / Fallback Behavior:
 *   - None (pure in-memory response).
 */

using Microsoft.AspNetCore.Mvc;

namespace ThreatLens.Api.Controllers
{
    /// <summary>
    /// Sample template controller returning synthetic weather forecast data.
    /// </summary>
    [ApiController]
    [Route("[controller]")]
    public class WeatherForecastController : ControllerBase
    {
        private static readonly string[] Summaries =
        [
            "Freezing", "Bracing", "Chilly", "Cool", "Mild", "Warm", "Balmy", "Hot", "Sweltering", "Scorching"
        ];

        [HttpGet(Name = "GetWeatherForecast")]
        public IEnumerable<WeatherForecast> Get()
        {
            return Enumerable.Range(1, 5).Select(index => new WeatherForecast
            {
                Date = DateOnly.FromDateTime(DateTime.Now.AddDays(index)),
                TemperatureC = Random.Shared.Next(-20, 55),
                Summary = Summaries[Random.Shared.Next(Summaries.Length)]
            })
            .ToArray();
        }
    }
}
