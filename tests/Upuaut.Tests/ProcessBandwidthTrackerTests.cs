using Upuaut.Core.Models;
using Upuaut.Scout.Services;
using Xunit;

namespace Upuaut.Tests;

public class ProcessBandwidthTrackerTests
{
    [Fact]
    public void RecordsPacketBytesAndCalculatesRollingRate()
    {
        var tracker = new ProcessBandwidthTracker();

        var frame1 = new PacketFrame
        {
            FrameNumber = 1,
            TotalLength = 1500,
            ProcessId = 1234,
            ProcessName = "chrome.exe",
            Timestamp = DateTime.UtcNow
        };

        var frame2 = new PacketFrame
        {
            FrameNumber = 2,
            TotalLength = 2500,
            ProcessId = 1234,
            ProcessName = "chrome.exe",
            Timestamp = DateTime.UtcNow
        };

        tracker.RecordPacket(frame1);
        tracker.RecordPacket(frame2);

        var top = tracker.GetTopTalkers(5);
        Assert.NotEmpty(top);

        var chrome = top.FirstOrDefault(t => t.ProcessName == "chrome.exe");
        Assert.NotNull(chrome);
        Assert.Equal(4000, chrome.CumulativeBytes);
        Assert.Equal(2, chrome.CumulativePackets);
        Assert.True(chrome.TotalBytesPerSec > 0);
        Assert.NotEmpty(chrome.SparklineSvgPath);

        var total = tracker.GetTotalMetrics();
        Assert.Equal(4000, total.CumulativeBytes);
        Assert.Equal(2, total.CumulativePackets);
    }

    [Fact]
    public void GeneratesValidSvgSparklinePathCoordinates()
    {
        var points = new double[] { 100, 500, 200, 800, 300 };
        string path = ProcessBandwidthTracker.GenerateSparklineSvg(points, 100, 24);

        Assert.NotNull(path);
        Assert.StartsWith("M 0.0,", path);
        Assert.Contains("L ", path);
    }

    [Fact]
    public void RanksTopTalkersByThroughput()
    {
        var tracker = new ProcessBandwidthTracker();

        // 10 packets of 1000 bytes for svchost
        for (int i = 0; i < 10; i++)
        {
            tracker.RecordPacket(new PacketFrame
            {
                FrameNumber = i,
                TotalLength = 1000,
                ProcessId = 400,
                ProcessName = "svchost.exe"
            });
        }

        // 5 packets of 500 bytes for notepad
        for (int i = 0; i < 5; i++)
        {
            tracker.RecordPacket(new PacketFrame
            {
                FrameNumber = 20 + i,
                TotalLength = 500,
                ProcessId = 800,
                ProcessName = "notepad.exe"
            });
        }

        var top = tracker.GetTopTalkers(2);
        Assert.Equal(2, top.Count);
        Assert.Equal("svchost.exe", top[0].ProcessName);
        Assert.Equal("notepad.exe", top[1].ProcessName);
    }
}
