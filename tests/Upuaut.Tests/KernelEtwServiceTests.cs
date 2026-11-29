using Upuaut.Chronicles.Services;
using Upuaut.Core.Models;
using Xunit;

namespace Upuaut.Tests;

public class KernelEtwServiceTests
{
    [Fact]
    public void IsAdministratorCheck_ReturnsBooleanWithoutThrowing()
    {
        bool isAdmin = KernelEtwService.IsAdministrator();
        // Just verify it evaluates safely on the host
        Assert.True(isAdmin || !isAdmin);
    }

    [Fact]
    public async Task StartAsync_WhenNotElevated_FiresStatusChangedAndDoesNotCrash()
    {
        using var service = new KernelEtwService();
        string? statusMsg = null;
        service.StatusChanged += (s, msg) => statusMsg = msg;

        // If not elevated (or in test runner), it should cleanly notify via StatusChanged
        await service.StartAsync();

        if (!KernelEtwService.IsAdministrator())
        {
            Assert.False(service.IsTracing);
            Assert.NotNull(statusMsg);
            Assert.Contains("Administrator", statusMsg);
        }

        await service.StopAsync();
    }

    [Fact]
    public void WindowsEventLogService_IncludesKernelEtwInAvailableChannels()
    {
        using var service = new WindowsEventLogService();
        var channels = service.GetAvailableChannels();

        Assert.NotEmpty(channels);
        Assert.Contains("Kernel-ETW (Real-Time)", channels);
    }
}
