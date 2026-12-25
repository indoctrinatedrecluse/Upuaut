using Markdig;
using Markdig.Renderers;
using System.IO;
using System.Text.RegularExpressions;

namespace Upuaut.UI.Components;

/// <summary>Renders provider/release Markdown without raw HTML, remote images, or unsafe link schemes.</summary>
public static partial class SafeMarkdownRenderer
{
    public const int MaximumCharacters = 512_000;
    private static readonly MarkdownPipeline Pipeline = new MarkdownPipelineBuilder().UsePipeTables().UseTaskLists().UseAutoLinks().DisableHtml().Build();

    public static string Render(string? markdown)
    {
        var source = markdown ?? string.Empty;
        if (source.Length > MaximumCharacters) source = source[..MaximumCharacters] + "\n\n_The response was truncated by Upuaut._";
        var document = Markdown.Parse(source, Pipeline);
        using var writer = new StringWriter();
        var renderer = new HtmlRenderer(writer) { LinkRewriter = RewriteLink };
        Pipeline.Setup(renderer);
        renderer.Render(document);
        return ImageTag().Replace(writer.ToString(), string.Empty);
    }

    /// <summary>
    /// Renders short Markdown text for inline card fields (strips a single outer <c>&lt;p&gt;…&lt;/p&gt;</c>
    /// wrapper while retaining the exact same HTML, image, and URL-scheme protections as <see cref="Render"/>).
    /// </summary>
    public static string RenderInline(string? markdown)
    {
        var html = Render(markdown).Trim();
        if (html.StartsWith("<p>", StringComparison.OrdinalIgnoreCase) && html.EndsWith("</p>", StringComparison.OrdinalIgnoreCase))
        {
            var inner = html[3..^4];
            if (!inner.Contains("<p>", StringComparison.OrdinalIgnoreCase))
                return inner;
        }
        return html;
    }

    private static string RewriteLink(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var absolute))
            return absolute.Scheme is "https" or "http" or "mailto" ? url : string.Empty;
        return url.StartsWith('#') ? url : string.Empty;
    }

    [GeneratedRegex("<img\\b[^>]*>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 100)]
    private static partial Regex ImageTag();
}
