using System.Text.Json;
using Upuaut.LogLab;
using Upuaut.LogLab.Models;
using Xunit;

namespace Upuaut.Tests;

public class LogLabVaultAndExportTests
{
    private readonly LogParserProfileService _profileService = new();
    private readonly LogReportExporter _exporter = new();

    [Fact]
    public void BuiltInProfiles_ContainAllExpandedVaultSchemas()
    {
        var profiles = _profileService.GetBuiltInProfiles();
        Assert.True(profiles.Count >= 9, $"Expected at least 9 built-in profiles, got {profiles.Count}");

        var names = profiles.Select(p => p.Name).ToList();
        Assert.Contains(".NET Console Log", names);
        Assert.Contains("Apache Error Log", names);
        Assert.Contains("Nginx Access Errors", names);
        Assert.Contains("Nginx/Apache Combined Access", names);
        Assert.Contains("IIS W3C Extended Log", names);
        Assert.Contains("RFC 3164 Syslog", names);
        Assert.Contains("RFC 5424 Syslog", names);
        Assert.Contains("Windows Firewall Log", names);
        Assert.Contains("Suricata / Snort Alert", names);
    }

    [Fact]
    public void ExportNdjson_ProducesValidLineDelimitedJson()
    {
        var doc = new LogDocument(
            "access.log",
            "C:\\logs\\access.log",
            1024,
            "UTF-8",
            LogDocumentFormat.CustomProfile,
            DateTimeOffset.UtcNow,
            "line 1\nline 2",
            new[] { "line 1", "line 2" },
            new[]
            {
                new ParsedLogEntry(1, 1, 1, DateTimeOffset.UtcNow, LogEntrySeverity.Information, "Nginx", "GET /api/v1/users HTTP/1.1", "line 1", new Dictionary<string, string> { ["HttpStatus"] = "200" }, "Matched profile"),
                new ParsedLogEntry(2, 2, 2, DateTimeOffset.UtcNow, LogEntrySeverity.Error, "Nginx", "GET /admin HTTP/1.1", "line 2", new Dictionary<string, string> { ["HttpStatus"] = "403" }, "Matched profile")
            },
            Array.Empty<string>(),
            LogContentKind.Text
        );

        var ndjson = _exporter.ExportNdjson(doc);
        var lines = ndjson.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        Assert.Equal(2, lines.Length);
        foreach (var line in lines)
        {
            using var jsonDoc = JsonDocument.Parse(line);
            var root = jsonDoc.RootElement;
            Assert.True(root.TryGetProperty("message", out _));
            Assert.True(root.TryGetProperty("severity", out _));
            Assert.True(root.TryGetProperty("fields", out _));
        }
    }

    [Fact]
    public void ExportOpenTelemetryJson_ProducesValidOtelSchema()
    {
        var doc = new LogDocument(
            "app.log",
            "C:\\logs\\app.log",
            512,
            "UTF-8",
            LogDocumentFormat.CustomProfile,
            DateTimeOffset.UtcNow,
            "error line",
            new[] { "error line" },
            new[]
            {
                new ParsedLogEntry(1, 1, 1, DateTimeOffset.UtcNow, LogEntrySeverity.Error, "Backend", "Database timeout after 30s", "error line", new Dictionary<string, string> { ["ErrorCode"] = "ETIMEDOUT" }, "Matched profile")
            },
            Array.Empty<string>(),
            LogContentKind.Text
        );

        var otelJson = _exporter.ExportOpenTelemetryJson(doc);
        using var jsonDoc = JsonDocument.Parse(otelJson);
        var root = jsonDoc.RootElement;

        Assert.True(root.TryGetProperty("resourceLogs", out var resourceLogs));
        Assert.Equal(JsonValueKind.Array, resourceLogs.ValueKind);

        var firstResource = resourceLogs[0];
        Assert.True(firstResource.TryGetProperty("scopeLogs", out var scopeLogs));
        var firstScope = scopeLogs[0];
        Assert.True(firstScope.TryGetProperty("logRecords", out var logRecords));

        var firstLog = logRecords[0];
        Assert.Equal(17, firstLog.GetProperty("severityNumber").GetInt32());
        Assert.Equal("ERROR", firstLog.GetProperty("severityText").GetString());
        Assert.Equal("Database timeout after 30s", firstLog.GetProperty("body").GetProperty("stringValue").GetString());
    }
}
