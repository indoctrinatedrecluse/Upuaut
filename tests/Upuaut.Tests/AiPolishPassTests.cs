using Upuaut.Core.AI;
using Upuaut.UI.Components;

namespace Upuaut.Tests;

public sealed class AiPolishPassTests
{
    [Fact]
    public void RenderInline_formats_markdown_without_outer_paragraph_and_strips_unsafe_html()
    {
        var html = SafeMarkdownRenderer.RenderInline("**High** risk on `updater.exe` <script>alert(1)</script> ![x](https://evil.test/p.png) [bad](javascript:alert(1)) [ok](https://example.com)");

        Assert.DoesNotContain("<p>", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<strong>High</strong>", html);
        Assert.Contains("<code>updater.exe</code>", html);
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("javascript:", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("href=\"https://example.com\"", html);
    }

    [Fact]
    public void New_prompt_builders_enforce_markdown_domain_and_budget()
    {
        var cluster = AiPromptEngine.BuildEventClusterRequest(
            "Application Error", 1000, "Error", 14,
            DateTime.UtcNow.AddHours(-1), DateTime.UtcNow, "fp-123",
            "Faulting app updater.exe", ["Sample 1", "Sample 2"]);
        Assert.Equal(AiAnalysisDomain.Chronicles, cluster.Domain);
        Assert.Contains("Markdown", cluster.SystemInstruction, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<exemplar-event>", cluster.UserPrompt);

        var conversation = AiPromptEngine.BuildPacketConversationRequest(
            "TCP", "192.168.1.5:50000", "1.1.1.1:443", 12, 4096,
            DateTime.UtcNow, "chrome.exe",
            ["0x1A2B example.com (14.2ms) -> 1.1.1.1"],
            ["TLS TLS 1.3 SNI=example.com ALPN=h2"],
            "GET / HTTP/1.1");
        Assert.Equal(AiAnalysisDomain.Scout, conversation.Domain);
        Assert.Contains("Markdown", conversation.SystemInstruction, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("TLS 1.3", conversation.UserPrompt);

        var doc = AiPromptEngine.BuildLogDocumentSummaryRequest(
            "app.log", "JsonLines", 500, 12, 45, 2,
            ["6× Access denied"], ["Burst detected: 10 errors in 5s"], ["L12 [Error] Timeout"]);
        Assert.Equal(AiAnalysisDomain.LogLab, doc.Domain);
        Assert.Contains("Markdown", doc.SystemInstruction, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Burst detected", doc.UserPrompt);
    }
}
