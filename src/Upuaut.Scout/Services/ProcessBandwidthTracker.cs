using System.Collections.Concurrent;
using System.Globalization;
using Upuaut.Core.Models;

namespace Upuaut.Scout.Services;

/// <summary>
/// High-performance thread-safe bandwidth and socket throughput accounting engine.
/// Computes rolling second-by-second throughput (KB/s, PPS) and generates SVG sparklines per process.
/// </summary>
public sealed class ProcessBandwidthTracker
{
    private sealed class ProcessBucket
    {
        public long Bytes;
        public long Packets;
    }

    private sealed class ProcessStats
    {
        public int? ProcessId;
        public string ProcessName = "System / Unknown";
        public long CumulativeBytes;
        public long CumulativePackets;
        public readonly ConcurrentDictionary<long, ProcessBucket> SecondBuckets = new();
    }

    private readonly ConcurrentDictionary<string, ProcessStats> _processes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<long, ProcessBucket> _totalBuckets = new();
    private long _totalCumulativeBytes;
    private long _totalCumulativePackets;
    private const int HistoryWindowSeconds = 30;

    public void RecordPacket(PacketFrame frame)
    {
        long nowSecond = DateTime.UtcNow.Ticks / TimeSpan.TicksPerSecond;
        string procKey = !string.IsNullOrWhiteSpace(frame.ProcessName)
            ? frame.ProcessName
            : frame.ProcessId.HasValue
                ? $"PID {frame.ProcessId.Value}"
                : "System / Unknown";

        var stats = _processes.GetOrAdd(procKey, key => new ProcessStats
        {
            ProcessId = frame.ProcessId,
            ProcessName = key
        });

        Interlocked.Add(ref stats.CumulativeBytes, frame.TotalLength);
        Interlocked.Increment(ref stats.CumulativePackets);
        Interlocked.Add(ref _totalCumulativeBytes, frame.TotalLength);
        Interlocked.Increment(ref _totalCumulativePackets);

        var bucket = stats.SecondBuckets.GetOrAdd(nowSecond, _ => new ProcessBucket());
        Interlocked.Add(ref bucket.Bytes, frame.TotalLength);
        Interlocked.Increment(ref bucket.Packets);

        var totBucket = _totalBuckets.GetOrAdd(nowSecond, _ => new ProcessBucket());
        Interlocked.Add(ref totBucket.Bytes, frame.TotalLength);
        Interlocked.Increment(ref totBucket.Packets);

        // Prune old buckets older than 60 seconds occasionally
        if ((frame.FrameNumber % 256) == 0)
        {
            long cutoff = nowSecond - 60;
            PruneBuckets(stats.SecondBuckets, cutoff);
            PruneBuckets(_totalBuckets, cutoff);
        }
    }

    public ProcessBandwidthMetrics GetTotalMetrics()
    {
        long currentSecond = DateTime.UtcNow.Ticks / TimeSpan.TicksPerSecond;
        var (rateBps, ratePps, history) = CalculateRateAndHistory(_totalBuckets, currentSecond);

        return new ProcessBandwidthMetrics
        {
            ProcessId = null,
            ProcessName = "All Network Flows",
            UploadBytesPerSec = rateBps * 0.5,
            DownloadBytesPerSec = rateBps * 0.5,
            UploadPacketsPerSec = ratePps * 0.5,
            DownloadPacketsPerSec = ratePps * 0.5,
            CumulativeBytes = Interlocked.Read(ref _totalCumulativeBytes),
            CumulativePackets = Interlocked.Read(ref _totalCumulativePackets),
            ActiveSocketCount = _processes.Count,
            HistoryPoints = history,
            SparklineSvgPath = GenerateSparklineSvg(history, 120, 26)
        };
    }

    public IReadOnlyList<ProcessBandwidthMetrics> GetTopTalkers(int limit = 8)
    {
        long currentSecond = DateTime.UtcNow.Ticks / TimeSpan.TicksPerSecond;
        var results = new List<ProcessBandwidthMetrics>(_processes.Count);

        foreach (var kvp in _processes)
        {
            var stats = kvp.Value;
            var (rateBps, ratePps, history) = CalculateRateAndHistory(stats.SecondBuckets, currentSecond);

            results.Add(new ProcessBandwidthMetrics
            {
                ProcessId = stats.ProcessId,
                ProcessName = stats.ProcessName,
                UploadBytesPerSec = rateBps * 0.5,
                DownloadBytesPerSec = rateBps * 0.5,
                UploadPacketsPerSec = ratePps * 0.5,
                DownloadPacketsPerSec = ratePps * 0.5,
                CumulativeBytes = Interlocked.Read(ref stats.CumulativeBytes),
                CumulativePackets = Interlocked.Read(ref stats.CumulativePackets),
                ActiveSocketCount = 1,
                HistoryPoints = history,
                SparklineSvgPath = GenerateSparklineSvg(history, 80, 20)
            });
        }

        return results
            .OrderByDescending(r => r.TotalBytesPerSec)
            .ThenByDescending(r => r.CumulativeBytes)
            .Take(limit)
            .ToList();
    }

    public void Reset()
    {
        _processes.Clear();
        _totalBuckets.Clear();
        Interlocked.Exchange(ref _totalCumulativeBytes, 0);
        Interlocked.Exchange(ref _totalCumulativePackets, 0);
    }

    private static (double RateBps, double RatePps, IReadOnlyList<double> History) CalculateRateAndHistory(
        ConcurrentDictionary<long, ProcessBucket> buckets, long currentSecond)
    {
        var history = new double[HistoryWindowSeconds];
        double recentBytes = 0;
        double recentPackets = 0;
        int sampleSeconds = 3;

        for (int i = 0; i < HistoryWindowSeconds; i++)
        {
            long sec = currentSecond - (HistoryWindowSeconds - 1 - i);
            if (buckets.TryGetValue(sec, out var b))
            {
                history[i] = b.Bytes;
                if (i >= HistoryWindowSeconds - sampleSeconds)
                {
                    recentBytes += b.Bytes;
                    recentPackets += b.Packets;
                }
            }
            else
            {
                history[i] = 0;
            }
        }

        double rateBps = recentBytes / Math.Max(1, sampleSeconds);
        double ratePps = recentPackets / Math.Max(1, sampleSeconds);

        return (rateBps, ratePps, history);
    }

    public static string GenerateSparklineSvg(IReadOnlyList<double> points, int width, int height)
    {
        if (points == null || points.Count < 2) return string.Empty;

        double max = 0;
        for (int i = 0; i < points.Count; i++)
        {
            if (points[i] > max) max = points[i];
        }

        if (max <= 0) max = 1.0;

        double stepX = (double)width / (points.Count - 1);
        var pathBuilder = new System.Text.StringBuilder();

        for (int i = 0; i < points.Count; i++)
        {
            double x = i * stepX;
            // Pad 2px top and bottom
            double y = height - 2 - ((points[i] / max) * (height - 4));

            if (i == 0)
                pathBuilder.AppendFormat(CultureInfo.InvariantCulture, "M {0:0.0},{1:0.0}", x, y);
            else
                pathBuilder.AppendFormat(CultureInfo.InvariantCulture, " L {0:0.0},{1:0.0}", x, y);
        }

        return pathBuilder.ToString();
    }

    private static void PruneBuckets(ConcurrentDictionary<long, ProcessBucket> buckets, long cutoff)
    {
        foreach (var key in buckets.Keys)
        {
            if (key < cutoff) buckets.TryRemove(key, out _);
        }
    }
}
