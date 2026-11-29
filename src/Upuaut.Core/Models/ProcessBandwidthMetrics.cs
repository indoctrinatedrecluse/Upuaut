namespace Upuaut.Core.Models;

public sealed record ProcessBandwidthMetrics
{
    public int? ProcessId { get; init; }
    public string ProcessName { get; init; } = "System / Unknown";
    public double UploadBytesPerSec { get; init; }
    public double DownloadBytesPerSec { get; init; }
    public double TotalBytesPerSec => UploadBytesPerSec + DownloadBytesPerSec;
    public double UploadPacketsPerSec { get; init; }
    public double DownloadPacketsPerSec { get; init; }
    public double TotalPacketsPerSec => UploadPacketsPerSec + DownloadPacketsPerSec;
    public long CumulativeBytes { get; init; }
    public long CumulativePackets { get; init; }
    public int ActiveSocketCount { get; init; }
    public IReadOnlyList<double> HistoryPoints { get; init; } = Array.Empty<double>();
    public string SparklineSvgPath { get; init; } = string.Empty;
}
