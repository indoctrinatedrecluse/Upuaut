using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace Upuaut.UI.Services;

public enum ToastLevel
{
    Info,
    Success,
    Warning,
    Error
}

public sealed record ToastNotification(
    string Id,
    string Title,
    string Message,
    ToastLevel Level,
    DateTime CreatedAt,
    int DurationMs = 3500
);

public sealed class ToastService
{
    private readonly List<ToastNotification> _toasts = new();
    private readonly object _lock = new();

    public event Action? OnChange;

    public IReadOnlyList<ToastNotification> Toasts
    {
        get
        {
            lock (_lock)
            {
                return _toasts.ToList();
            }
        }
    }

    public void Notify(string message, string? title = null, ToastLevel level = ToastLevel.Success, int durationMs = 3500)
    {
        var toast = new ToastNotification(
            Guid.NewGuid().ToString("N"),
            title ?? (level switch
            {
                ToastLevel.Success => "FORENSIC ARTIFACT COPIED",
                ToastLevel.Warning => "SECURITY ADVISORY",
                ToastLevel.Error => "SUBSYSTEM ERROR",
                _ => "SYSTEM NOTICE"
            }),
            message,
            level,
            DateTime.UtcNow,
            durationMs
        );

        lock (_lock)
        {
            _toasts.Add(toast);
        }

        OnChange?.Invoke();

        _ = Task.Run(async () =>
        {
            await Task.Delay(durationMs);
            Remove(toast.Id);
        });
    }

    public void Remove(string id)
    {
        lock (_lock)
        {
            _toasts.RemoveAll(t => t.Id == id);
        }
        OnChange?.Invoke();
    }
}
