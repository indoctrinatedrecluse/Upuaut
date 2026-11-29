using Upuaut.Core.Diagnostics;
using Xunit;

namespace Upuaut.Tests;

public class GeoIpLookupTests
{
    [Theory]
    [InlineData("127.0.0.1", "Loopback", true)]
    [InlineData("10.0.4.15", "Private LAN", true)]
    [InlineData("172.16.50.1", "Private LAN", true)]
    [InlineData("192.168.1.254", "Private LAN", true)]
    [InlineData("169.254.10.20", "Link-Local", true)]
    [InlineData("100.64.0.1", "Carrier-Grade NAT", true)]
    [InlineData("::1", "Loopback", true)]
    [InlineData("fe80::1ff:fe23:4567:890a", "Link-Local", true)]
    public void ResolvesPrivateAndLocalAddressesCorrectly(string ip, string expectedCategory, bool isPrivate)
    {
        var result = GeoIpLookup.Resolve(ip);

        Assert.Equal(ip, result.IpAddress);
        Assert.Equal(expectedCategory, result.Category);
        Assert.Equal(isPrivate, result.IsPrivateOrLocal);
    }

    [Theory]
    [InlineData("1.1.1.1", "Cloudflare", "AS13335", "US")]
    [InlineData("8.8.8.8", "Google", "AS15169", "US")]
    [InlineData("9.9.9.9", "Quad9", "AS19281", "CH")]
    [InlineData("20.42.0.1", "Microsoft", "AS8075", "US")]
    [InlineData("52.96.10.20", "Microsoft", "AS8075", "US")]
    [InlineData("3.5.10.20", "Amazon", "AS16509", "US")]
    [InlineData("140.82.112.4", "GitHub", "AS54113", "US")]
    public void ResolvesMajorPublicCloudAndDnsProviders(string ip, string orgSubstring, string expectedAsn, string expectedCountry)
    {
        var result = GeoIpLookup.Resolve(ip);

        Assert.False(result.IsPrivateOrLocal);
        Assert.Equal(expectedAsn, result.Asn);
        Assert.Equal(expectedCountry, result.CountryCode);
        Assert.Contains(orgSubstring, result.Organization ?? string.Empty);
        Assert.NotNull(result.FlagEmoji);
    }

    [Fact]
    public void GeneratesValidFlagEmojiForIsoCodes()
    {
        Assert.Equal("🇺🇸", GeoIpLookup.GetFlagEmoji("US"));
        Assert.Equal("🇩🇪", GeoIpLookup.GetFlagEmoji("DE"));
        Assert.Equal("🇬🇧", GeoIpLookup.GetFlagEmoji("GB"));
        Assert.Equal("🇨🇭", GeoIpLookup.GetFlagEmoji("CH"));
        Assert.Equal("🇯🇵", GeoIpLookup.GetFlagEmoji("JP"));
        Assert.Equal("🌐", GeoIpLookup.GetFlagEmoji(string.Empty));
    }
}
