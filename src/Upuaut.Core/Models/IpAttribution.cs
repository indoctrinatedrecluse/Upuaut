namespace Upuaut.Core.Models;

public sealed record IpAttribution
{
    public string IpAddress { get; init; } = string.Empty;
    public bool IsPrivateOrLocal { get; init; }
    public string Category { get; init; } = "Public Internet";
    public string? CountryCode { get; init; }
    public string? CountryName { get; init; }
    public string? Asn { get; init; }
    public string? Organization { get; init; }
    public string? FlagEmoji { get; init; }
}
