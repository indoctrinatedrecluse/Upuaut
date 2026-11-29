using Upuaut.Core.Models;
using Upuaut.Weigher.Services;
using Xunit;

namespace Upuaut.Tests;

public class ScalesOfMaatConfidenceTests
{
    private readonly WeigherEngine _engine = new();

    [Fact]
    public void Correlate_WithPidAndEndpointMatch_YieldsHighConfidence()
    {
        var now = DateTime.UtcNow;
        var log = new LogRecord
        {
            RecordId = 1,
            EventId = 4688,
            ProviderName = "Microsoft-Windows-Security-Auditing",
            Timestamp = now,
            ProcessId = 4120,
            Message = "A new process has been created by PID 4120 connecting to 192.168.1.50",
            EventData = new Dictionary<string, string>
            {
                ["ProcessId"] = "4120",
                ["DestinationAddress"] = "192.168.1.50"
            }
        };

        var packet = new PacketFrame
        {
            FrameNumber = 10,
            Timestamp = now.AddMilliseconds(50),
            Protocol = NetworkProtocol.TCP,
            TransportProtocol = NetworkProtocol.TCP,
            SourceIp = "192.168.1.100",
            SourcePort = 54321,
            DestinationIp = "192.168.1.50",
            DestinationPort = 443,
            ProcessId = 4120,
            ProcessName = "curl.exe"
        };

        var items = _engine.Correlate(new[] { log }, new[] { packet }, TimeSpan.FromSeconds(2.5));

        Assert.Single(items);
        var item = items[0];
        Assert.NotNull(item.NearestPacket);
        Assert.True(item.OverallConfidence >= 80, $"Expected confidence >= 80, got {item.OverallConfidence}");
        Assert.Equal("Verified Match", item.ConfidenceTier);
        Assert.True(item.TimeDeltaScore >= 95);
        Assert.Equal(100, item.EntityMatchScore);
        Assert.Contains(item.PacketMatchBasis, b => b.Contains("4120"));
        Assert.Contains(item.PacketMatchBasis, b => b.Contains("192.168.1.50"));
    }

    [Fact]
    public void Correlate_TemporalOnlyWithoutEntityMatch_CapsConfidence()
    {
        var now = DateTime.UtcNow;
        var log = new LogRecord
        {
            RecordId = 2,
            EventId = 1000,
            ProviderName = "Application Error",
            Timestamp = now,
            Message = "Application crashed without network details"
        };

        var packet = new PacketFrame
        {
            FrameNumber = 20,
            Timestamp = now.AddMilliseconds(100),
            Protocol = NetworkProtocol.UDP,
            TransportProtocol = NetworkProtocol.UDP,
            SourceIp = "10.0.0.1",
            SourcePort = 12345,
            DestinationIp = "10.0.0.2",
            DestinationPort = 53
        };

        var items = _engine.Correlate(new[] { log }, new[] { packet }, TimeSpan.FromSeconds(2.5));

        Assert.Single(items);
        var item = items[0];
        Assert.NotNull(item.NearestPacket);
        Assert.Empty(item.PacketMatchBasis);
        Assert.True(item.OverallConfidence <= 50, $"Expected confidence <= 50 for temporal-only match, got {item.OverallConfidence}");
        Assert.Equal("Moderate Lead", item.ConfidenceTier);
    }
}
