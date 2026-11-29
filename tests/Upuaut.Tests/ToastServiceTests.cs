using Upuaut.UI.Services;
using Xunit;

namespace Upuaut.Tests;

public class ToastServiceTests
{
    [Fact]
    public void Notify_AddsToastAndFiresEvent()
    {
        var service = new ToastService();
        var eventFired = false;
        service.OnChange += () => eventFired = true;

        service.Notify("Test message", "Test Title", ToastLevel.Success, 5000);

        Assert.True(eventFired);
        Assert.Single(service.Toasts);
        var toast = service.Toasts[0];
        Assert.Equal("Test message", toast.Message);
        Assert.Equal("Test Title", toast.Title);
        Assert.Equal(ToastLevel.Success, toast.Level);
    }

    [Fact]
    public void Notify_DefaultTitleBasedOnLevel()
    {
        var service = new ToastService();
        service.Notify("Success msg", level: ToastLevel.Success);
        service.Notify("Warning msg", level: ToastLevel.Warning);
        service.Notify("Error msg", level: ToastLevel.Error);

        var toasts = service.Toasts;
        Assert.Equal(3, toasts.Count);
        Assert.Equal("FORENSIC ARTIFACT COPIED", toasts[0].Title);
        Assert.Equal("SECURITY ADVISORY", toasts[1].Title);
        Assert.Equal("SUBSYSTEM ERROR", toasts[2].Title);
    }

    [Fact]
    public void Remove_RemovesToastAndFiresEvent()
    {
        var service = new ToastService();
        service.Notify("Message 1");
        service.Notify("Message 2");

        var firstId = service.Toasts[0].Id;
        var eventFired = false;
        service.OnChange += () => eventFired = true;

        service.Remove(firstId);

        Assert.True(eventFired);
        Assert.Single(service.Toasts);
        Assert.DoesNotContain(service.Toasts, t => t.Id == firstId);
    }
}
