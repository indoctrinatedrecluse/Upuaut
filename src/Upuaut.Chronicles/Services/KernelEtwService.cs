using System.Security.Principal;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Upuaut.Core.Diagnostics;
using Upuaut.Core.Models;

namespace Upuaut.Chronicles.Services;

/// <summary>
/// Real-time Kernel Event Tracing for Windows (ETW) engine.
/// Captures sub-millisecond process creation with full command lines, image loads, and kernel TCP connects.
/// </summary>
public sealed class KernelEtwService : IDisposable, IAsyncDisposable
{
    private TraceEventSession? _session;
    private Task? _processingTask;
    private CancellationTokenSource? _cts;
    private bool _isTracing;
    private long _recordCounter;

    public bool IsTracing => _isTracing;

    public event EventHandler<LogRecord>? RecordCaptured;
    public event EventHandler<string>? StatusChanged;

    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (_isTracing) return;

        if (!IsAdministrator())
        {
            StatusChanged?.Invoke(this, "Real-Time Kernel ETW requires Administrator privileges. Elevated restart required for kernel traces.");
            AppLogger.Warning("KernelEtwService", "Start requested but process is not elevated as Administrator.");
            return;
        }

        try
        {
            StatusChanged?.Invoke(this, "Initializing Kernel ETW tracing session...");

            // If an orphaned kernel session from a previous run exists, dispose it cleanly
            try
            {
                var existing = TraceEventSession.GetActiveSession(KernelTraceEventParser.KernelSessionName);
                existing?.Dispose();
            }
            catch
            {
                // Best effort cleanup
            }

            _session = new TraceEventSession(KernelTraceEventParser.KernelSessionName)
            {
                StopOnDispose = true
            };

            _session.EnableKernelProvider(
                KernelTraceEventParser.Keywords.Process |
                KernelTraceEventParser.Keywords.NetworkTCPIP |
                KernelTraceEventParser.Keywords.ImageLoad);

            _session.Source.Kernel.ProcessStart += data =>
            {
                var id = Interlocked.Increment(ref _recordCounter);
                var record = new LogRecord
                {
                    RecordId = id,
                    EventId = 1,
                    ProviderName = "Microsoft-Windows-Kernel-Process",
                    Channel = "Kernel-ETW",
                    Level = LogSeverityLevel.Information,
                    Timestamp = data.TimeStamp.ToUniversalTime(),
                    ProcessId = data.ProcessID,
                    TaskCategory = "Process Creation",
                    IsRealTimeEtw = true,
                    Message = $"Process Created: {data.ImageFileName} (PID {data.ProcessID}, Parent {data.ParentID}) [Command: {data.CommandLine}]",
                    EventData = new Dictionary<string, string>
                    {
                        ["ProcessId"] = data.ProcessID.ToString(),
                        ["ParentProcessId"] = data.ParentID.ToString(),
                        ["ImageFileName"] = data.ImageFileName,
                        ["CommandLine"] = data.CommandLine ?? string.Empty
                    },
                    NormalizedEventData = new Dictionary<string, string>
                    {
                        ["ProcessId"] = data.ProcessID.ToString(),
                        ["ParentProcessId"] = data.ParentID.ToString(),
                        ["ProcessName"] = data.ImageFileName,
                        ["CommandLine"] = data.CommandLine ?? string.Empty
                    }
                };

                RecordCaptured?.Invoke(this, record);
            };

            _session.Source.Kernel.ProcessStop += data =>
            {
                var id = Interlocked.Increment(ref _recordCounter);
                var record = new LogRecord
                {
                    RecordId = id,
                    EventId = 2,
                    ProviderName = "Microsoft-Windows-Kernel-Process",
                    Channel = "Kernel-ETW",
                    Level = LogSeverityLevel.Information,
                    Timestamp = data.TimeStamp.ToUniversalTime(),
                    ProcessId = data.ProcessID,
                    TaskCategory = "Process Exit",
                    IsRealTimeEtw = true,
                    Message = $"Process Terminated: {data.ImageFileName} (PID {data.ProcessID}, Exit Code: {data.ExitStatus})",
                    EventData = new Dictionary<string, string>
                    {
                        ["ProcessId"] = data.ProcessID.ToString(),
                        ["ImageFileName"] = data.ImageFileName,
                        ["ExitStatus"] = data.ExitStatus.ToString()
                    }
                };

                RecordCaptured?.Invoke(this, record);
            };

            _session.Source.Kernel.TcpIpConnect += data =>
            {
                var id = Interlocked.Increment(ref _recordCounter);
                var record = new LogRecord
                {
                    RecordId = id,
                    EventId = 10,
                    ProviderName = "Microsoft-Windows-Kernel-Network",
                    Channel = "Kernel-ETW",
                    Level = LogSeverityLevel.Information,
                    Timestamp = data.TimeStamp.ToUniversalTime(),
                    ProcessId = data.ProcessID,
                    TaskCategory = "Network Connect",
                    IsRealTimeEtw = true,
                    Message = $"Kernel TCP Outbound Connect: {data.saddr}:{data.sport} → {data.daddr}:{data.dport} (PID {data.ProcessID})",
                    EventData = new Dictionary<string, string>
                    {
                        ["ProcessId"] = data.ProcessID.ToString(),
                        ["SourceIp"] = data.saddr.ToString(),
                        ["SourcePort"] = data.sport.ToString(),
                        ["DestinationIp"] = data.daddr.ToString(),
                        ["DestinationPort"] = data.dport.ToString()
                    }
                };

                RecordCaptured?.Invoke(this, record);
            };

            _session.Source.Kernel.ImageLoad += data =>
            {
                var id = Interlocked.Increment(ref _recordCounter);
                var record = new LogRecord
                {
                    RecordId = id,
                    EventId = 7,
                    ProviderName = "Microsoft-Windows-Kernel-Process",
                    Channel = "Kernel-ETW",
                    Level = LogSeverityLevel.Verbose,
                    Timestamp = data.TimeStamp.ToUniversalTime(),
                    ProcessId = data.ProcessID,
                    TaskCategory = "Image Load",
                    IsRealTimeEtw = true,
                    Message = $"Image Loaded: {data.FileName} into PID {data.ProcessID} (Base: 0x{data.ImageBase:X})",
                    EventData = new Dictionary<string, string>
                    {
                        ["ProcessId"] = data.ProcessID.ToString(),
                        ["FileName"] = data.FileName,
                        ["ImageBase"] = $"0x{data.ImageBase:X}"
                    }
                };

                RecordCaptured?.Invoke(this, record);
            };

            _cts = new CancellationTokenSource();
            _isTracing = true;
            StatusChanged?.Invoke(this, "Real-Time Kernel ETW session active (Process, Network, ImageLoad).");

            _processingTask = Task.Factory.StartNew(
                () =>
                {
                    try
                    {
                        _session.Source.Process();
                    }
                    catch (Exception ex)
                    {
                        AppLogger.Warning("KernelEtwService", $"TraceEvent processing loop ended: {ex.Message}");
                    }
                },
                TaskCreationOptions.LongRunning);

            await Task.CompletedTask;
        }
        catch (Exception ex)
        {
            _isTracing = false;
            AppLogger.Error("KernelEtwService", $"Failed to start Kernel ETW session: {ex.Message}", ex);
            StatusChanged?.Invoke(this, $"Kernel ETW startup failed: {ex.Message}");
        }
    }

    public async Task StopAsync()
    {
        if (!_isTracing) return;

        StatusChanged?.Invoke(this, "Stopping Kernel ETW session...");
        _isTracing = false;

        try
        {
            _session?.Stop();
            _session?.Dispose();
            _session = null;
        }
        catch (Exception ex)
        {
            AppLogger.Warning("KernelEtwService", $"Error stopping ETW session: {ex.Message}");
        }

        if (_processingTask != null)
        {
            try
            {
                await Task.WhenAny(_processingTask, Task.Delay(1000));
            }
            catch
            {
                // Ignored
            }
            _processingTask = null;
        }

        StatusChanged?.Invoke(this, "Kernel ETW session stopped.");
    }

    public void Dispose()
    {
        try { StopAsync().GetAwaiter().GetResult(); } catch { }
        _cts?.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _cts?.Dispose();
    }
}
