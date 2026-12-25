using System.Net;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Upuaut.Core.AI;
using Upuaut.Core.Models;
using Upuaut.UI.Components;

namespace Upuaut.Tests;

public sealed class AiPhase3UnifiedTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "upuaut-ai-p3-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); }
        catch { }
    }

    private static InvestigationEvidenceScope BuildSampleScope()
    {
        var packet = new PacketFrame
        {
            FrameNumber = 42,
            Timestamp = new DateTime(2026, 12, 25, 10, 0, 1, DateTimeKind.Utc),
            SourceIp = "192.168.1.10",
            DestinationIp = "1.1.1.1",
            SourcePort = 51234,
            DestinationPort = 443,
            Protocol = NetworkProtocol.TLS,
            TransportProtocol = NetworkProtocol.TCP,
            TotalLength = 512,
            ProcessName = "updater.exe",
            ProcessId = 4420,
            Summary = "TLS ClientHello api.example.com",
            TlsInfo = new TlsMetadata { SniHostname = "api.example.com", Ja4Hash = "t13d1516h2_8daaf6152771_b0da82dd1658" }
        };

        var log = new LogRecord
        {
            RecordId = 1234,
            EventId = 1000,
            Channel = "Application",
            ProviderName = "Application Error",
            Level = LogSeverityLevel.Error,
            Timestamp = new DateTime(2026, 12, 25, 10, 0, 0, DateTimeKind.Utc),
            Message = "Faulting app updater.exe code 0xC0000005 Bearer sk-ant-api03-abcdefghijklmnop123456 user alice@example.com"
        };

        var item = new TriageItem(
            Log: log,
            NearestPacket: packet,
            TimeDelta: TimeSpan.FromSeconds(1),
            NearbyPacketCount: 2,
            ProximityScore: 85,
            OverallConfidence: 88,
            ConfidenceTier: "High Confidence",
            PacketMatchBasis: ["Endpoint match"]);

        return new InvestigationEvidenceScope(
            CaseTitle: "Updater Crash Case",
            TimeWindowDescription: "Last 1 hour",
            TriageItems: [item],
            Packets: [packet],
            AnalystNotes: new Dictionary<string, string> { ["Application:1234:1000"] = "Reproduced twice." },
            RedactionOptions: AiRedactionOptions.Default);
    }

    [Fact]
    public async Task ToolSuite_executes_all_read_only_tools_redacts_output_and_records_audit_trail()
    {
        var scope = BuildSampleScope();
        var liveCalls = new List<AiToolInvocationRecord>();
        var suite = new InvestigationToolSuite(scope, rec => liveCalls.Add(rec));
        var tools = suite.CreateTools().OfType<AIFunction>().ToDictionary(t => t.Name);

        Assert.Equal(6, tools.Count);

        var overview = await tools["get_incident_overview"].InvokeAsync();
        Assert.Contains("1234", JsonSerializer.Serialize(overview));

        var search = await tools["search_events"].InvokeAsync(new AIFunctionArguments { ["query"] = "updater" });
        var searchStr = JsonSerializer.Serialize(search);
        Assert.Contains("EVT:1234", searchStr);
        Assert.DoesNotContain("sk-ant-api03-", searchStr);
        Assert.DoesNotContain("alice@example.com", searchStr);

        var detail = await tools["get_event_details"].InvokeAsync(new AIFunctionArguments { ["recordId"] = "EVT:1234" });
        Assert.Contains("PKT:42", JsonSerializer.Serialize(detail));
        Assert.Contains("Reproduced twice.", JsonSerializer.Serialize(detail));

        var packets = await tools["query_packets"].InvokeAsync(new AIFunctionArguments { ["ipOrHost"] = "api.example.com" });
        Assert.Contains("t13d1516h2", JsonSerializer.Serialize(packets));

        var status = await tools["lookup_status_code"].InvokeAsync(new AIFunctionArguments { ["hexCode"] = "0xC0000005" });
        Assert.Contains("STATUS_ACCESS_VIOLATION", JsonSerializer.Serialize(status));

        var geo = await tools["lookup_ip"].InvokeAsync(new AIFunctionArguments { ["ipAddress"] = "1.1.1.1" });
        Assert.Contains("Cloudflare", JsonSerializer.Serialize(geo));

        Assert.Equal(6, suite.AuditTrail.Count);
        Assert.Equal(6, liveCalls.Count);
    }

    [Fact]
    public async Task UnifiedInvestigator_runs_function_invoking_loop_and_parses_typed_rca_report()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        vault.SaveProfile(
            new AiProfileDraft(null, "OpenRouter Claude", AiProvider.OpenRouter, "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4"),
            "sk-or-test");

        var callCount = 0;
        var fakeClient = new FakeToolLoopClient((messages, options) =>
        {
            callCount++;
            if (callCount == 1)
            {
                Assert.NotNull(options?.Tools);
                Assert.Equal(6, options.Tools.Count);
                return new ChatResponse(new ChatMessage(ChatRole.Assistant,
                    [new FunctionCallContent("call-1", "get_incident_overview", new Dictionary<string, object?>())]));
            }

            // Second turn receives the tool result message and returns structured JSON RCA.
            Assert.Contains(messages, m => m.Role == ChatRole.Tool);
            const string json = """
                ```json
                {
                  "executiveSummary": "updater.exe crashed with STATUS_ACCESS_VIOLATION right after opening TLS to api.example.com.",
                  "severityAssessment": "High",
                  "hypotheses": [
                    {
                      "title": "Faulty TLS response handler",
                      "confidence": "Medium",
                      "reasoning": "Crash followed 1s before TLS ClientHello on the same process.",
                      "supportingEvidenceIds": ["EVT:1234", "PKT:42"]
                    }
                  ],
                  "citedEvidence": [
                    { "id": "EVT:1234", "source": "Chronicles", "summary": "Access violation in updater.exe" },
                    { "id": "PKT:42", "source": "Scout", "summary": "TLS ClientHello to api.example.com" }
                  ],
                  "recommendedActions": [
                    { "action": "Capture a minidump for updater.exe", "safetyLevel": "Read-Only", "rationale": "Confirm faulting frame" }
                  ],
                  "uncertaintiesAndGaps": ["No native stack symbols yet."]
                }
                ```
                """;
            return new ChatResponse(new ChatMessage(ChatRole.Assistant, json))
            {
                ModelId = "anthropic/claude-sonnet-4",
                Usage = new UsageDetails { InputTokenCount = 520, OutputTokenCount = 210 }
            };
        });

        var investigator = new UnifiedInvestigatorService(vault, new FakeFactory(fakeClient));
        var result = await investigator.InvestigateAsync(BuildSampleScope());

        Assert.Equal(2, callCount);
        Assert.Single(result.ToolAuditTrail);
        Assert.Equal("get_incident_overview", result.ToolAuditTrail[0].ToolName);
        Assert.Equal("High", result.Report.SeverityAssessment);
        Assert.Single(result.Report.EffectiveHypotheses);
        Assert.Equal(2, result.Report.EffectiveCitations.Count);
        Assert.Equal(520, result.InputTokens);
        Assert.Equal(210, result.OutputTokens);

        var markdown = UnifiedInvestigatorService.ExportReportMarkdown(result, "Updater Crash Case");
        Assert.Contains("# Upuaut Unified RCA Report", markdown);
        Assert.Contains("EVT:1234", markdown);
        Assert.Contains("Local Tool Audit Trail", markdown);
    }

    [Fact]
    public void ParseRcaReport_falls_back_gracefully_for_free_form_markdown()
    {
        var report = UnifiedInvestigatorService.ParseRcaReport("### Quick Take\nLikely network timeout.");
        Assert.Equal("Informational", report.SeverityAssessment);
        Assert.NotNull(report.RawMarkdownFallback);
        Assert.Contains("Likely network timeout", report.RawMarkdownFallback);
    }

    [Fact]
    public async Task UnifiedIncidentWorkbench_renders_scope_and_ready_button()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        vault.SaveProfile(
            new AiProfileDraft(null, "Local Ollama", AiProvider.Ollama, "http://localhost:11434", "llama3.2"),
            null);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IAiProfileVaultService>(vault);
        services.AddSingleton<IUnifiedInvestigatorService>(new StubInvestigator());
        services.AddSingleton<AiSettingsDialogCoordinator>();

        using var provider = services.BuildServiceProvider();
        using var renderer = new HtmlRenderer(provider, provider.GetRequiredService<ILoggerFactory>());
        var scope = BuildSampleScope();

        var html = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var parameters = ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                [nameof(UnifiedIncidentWorkbench.CaseTitle)] = scope.CaseTitle,
                [nameof(UnifiedIncidentWorkbench.Items)] = scope.TriageItems,
                [nameof(UnifiedIncidentWorkbench.Packets)] = scope.Packets
            });
            var output = await renderer.RenderComponentAsync<UnifiedIncidentWorkbench>(parameters);
            return output.ToHtmlString();
        });

        Assert.Contains("Analyze Full Incident Window", html);
        Assert.Contains("1 EVENTS", html);
        Assert.Contains("1 FRAMES", html);
        Assert.Contains("OLLAMA", html);
    }

    // --- Test Doubles ---

    private sealed class FakeProtector : ISecretProtector
    {
        public string Protect(string plaintext) => "ENC:" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(plaintext));
        public string Unprotect(string protectedValue) =>
            System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(protectedValue[4..]));
    }

    private sealed class FakeFactory(IChatClient client) : IAiChatClientFactory
    {
        public IChatClient CreateChatClient(AiProfile profile, string? apiKey) => client;
    }

    private sealed class FakeToolLoopClient(Func<List<ChatMessage>, ChatOptions?, ChatResponse> responder) : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
            => Task.FromResult(responder(messages.ToList(), options));

        public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.CompletedTask;
            yield break;
        }

        public object? GetService(Type serviceType, object? serviceKey = null) => null;
        public void Dispose() { }
    }

    private sealed class StubInvestigator : IUnifiedInvestigatorService
    {
        public Task<UnifiedInvestigationResult> InvestigateAsync(
            InvestigationEvidenceScope scope,
            Action<AiToolInvocationRecord>? onToolInvoked = null,
            Action<string>? onNotice = null,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
}
