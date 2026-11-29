using Upuaut.Core.Diagnostics;
using Upuaut.CrashForensics;
using Xunit;

namespace Upuaut.Tests;

public class OsirisExceptionIntelligenceTests
{
    [Theory]
    [InlineData(0xC0000005, "STATUS_ACCESS_VIOLATION")]
    [InlineData(0xC00000FD, "STATUS_STACK_OVERFLOW")]
    [InlineData(0xC0000409, "STATUS_STACK_BUFFER_OVERRUN")]
    [InlineData(0xE0434352, "CLR_EXCEPTION")]
    [InlineData(0xC0000374, "STATUS_HEAP_CORRUPTION")]
    [InlineData(0xC000001D, "STATUS_ILLEGAL_INSTRUCTION")]
    public void WindowsStatusLookup_HasRemediationGuidanceForCriticalExceptions(uint code, string expectedSymbol)
    {
        var found = WindowsStatusLookup.TryGetStatus(code, out var info);
        Assert.True(found);
        Assert.Equal(expectedSymbol, info.SymbolicName);
        Assert.False(string.IsNullOrWhiteSpace(info.Remediation), $"Expected remediation for {expectedSymbol}");
    }

    [Fact]
    public void ExplainException_AccessViolation_IncludesOperationAndAddressRemediation()
    {
        // 0xC0000005 with operation = write (1), address = 0x00000000 (null page)
        var parameters = new ulong[] { 1, 0x00000000 };
        var finding = CrashArtifactAnalyzer.ExplainException(0xC0000005, 1234, 0x7FFF1234, parameters);

        Assert.NotNull(finding);
        Assert.Contains("Access violation", finding.Headline);
        Assert.Contains(finding.Checks, c => c.Contains("Null pointer dereference"));
        Assert.Contains(finding.Checks, c => c.Contains("write"));
    }

    [Fact]
    public void ExplainException_StackOverflow_IncludesRecursionGuidance()
    {
        var finding = CrashArtifactAnalyzer.ExplainException(0xC00000FD, 5678, 0x7FFF9999, []);

        Assert.NotNull(finding);
        Assert.Contains("Stack overflow", finding.Headline);
        Assert.Contains(finding.Checks, c => c.Contains("recursion"));
    }

    [Fact]
    public void ExplainException_StackBufferOverrun_IncludesGsCookieGuidance()
    {
        var finding = CrashArtifactAnalyzer.ExplainException(0xC0000409, 4321, 0x7FFF8888, []);

        Assert.NotNull(finding);
        Assert.Contains("Fail-fast termination", finding.Headline);
        Assert.Contains(finding.Checks, c => c.Contains("/GS stack canary"));
    }

    [Fact]
    public void ExplainException_ClrException_IncludesSosGuidance()
    {
        var finding = CrashArtifactAnalyzer.ExplainException(0xE0434352, 9876, 0x7FFF7777, []);

        Assert.NotNull(finding);
        Assert.Contains("CLR exception", finding.Headline);
        Assert.Contains(finding.Checks, c => c.Contains("Event ID 1026"));
        Assert.Contains(finding.Checks, c => c.Contains("!pe"));
    }
}
