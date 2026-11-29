using System.Net;
using System.Net.Sockets;
using Upuaut.Core.Models;

namespace Upuaut.Core.Diagnostics;

/// <summary>
/// Fast, embedded offline IP attribution and Autonomous System classifier.
/// Identifies private LAN, loopback, CGNAT, major cloud/CDN/DNS providers, and country locations.
/// </summary>
public static class GeoIpLookup
{
    private record RangeEntry(uint Network, uint Mask, string Category, string? CountryCode, string? CountryName, string? Asn, string? Org);

    private static readonly List<RangeEntry> Ipv4Ranges = new()
    {
        // Loopback & Local
        ParseEntry("127.0.0.0", 8, "Loopback", null, null, null, "Localhost"),
        ParseEntry("0.0.0.0", 8, "Current Network", null, null, null, "RFC 6890"),

        // RFC 1918 Private LAN
        ParseEntry("10.0.0.0", 8, "Private LAN", null, null, null, "RFC 1918 Private Network"),
        ParseEntry("172.16.0.0", 12, "Private LAN", null, null, null, "RFC 1918 Private Network"),
        ParseEntry("192.168.0.0", 16, "Private LAN", null, null, null, "RFC 1918 Private Network"),

        // Link-Local & CGNAT
        ParseEntry("169.254.0.0", 16, "Link-Local", null, null, null, "APIPA Auto-Configuration"),
        ParseEntry("100.64.0.0", 10, "Carrier-Grade NAT", null, null, null, "RFC 6598 Shared CGNAT"),

        // Multicast & Broadcast
        ParseEntry("224.0.0.0", 4, "Multicast", null, null, null, "Local/Internet Multicast"),
        ParseEntry("255.255.255.255", 32, "Limited Broadcast", null, null, null, "Local Broadcast"),

        // Documentation / Bogon
        ParseEntry("192.0.2.0", 24, "Documentation", null, null, null, "TEST-NET-1"),
        ParseEntry("198.51.100.0", 24, "Documentation", null, null, null, "TEST-NET-2"),
        ParseEntry("203.0.113.0", 24, "Documentation", null, null, null, "TEST-NET-3"),

        // Known Global DNS & Tech Infrastructure
        ParseEntry("1.1.1.0", 24, "Public DNS / Anycast", "US", "United States", "AS13335", "Cloudflare, Inc."),
        ParseEntry("1.0.0.0", 24, "Public DNS / Anycast", "US", "United States", "AS13335", "Cloudflare, Inc."),
        ParseEntry("104.16.0.0", 12, "Cloud / CDN", "US", "United States", "AS13335", "Cloudflare, Inc."),
        ParseEntry("172.64.0.0", 13, "Cloud / CDN", "US", "United States", "AS13335", "Cloudflare, Inc."),

        ParseEntry("8.8.8.0", 24, "Public DNS / Anycast", "US", "United States", "AS15169", "Google LLC"),
        ParseEntry("8.8.4.0", 24, "Public DNS / Anycast", "US", "United States", "AS15169", "Google LLC"),
        ParseEntry("142.250.0.0", 15, "Public Cloud", "US", "United States", "AS15169", "Google LLC"),
        ParseEntry("172.217.0.0", 16, "Public Cloud", "US", "United States", "AS15169", "Google LLC"),
        ParseEntry("34.64.0.0", 10, "Public Cloud", "US", "United States", "AS15169", "Google Cloud Platform"),
        ParseEntry("35.184.0.0", 13, "Public Cloud", "US", "United States", "AS15169", "Google Cloud Platform"),

        ParseEntry("9.9.9.0", 24, "Public DNS / Anycast", "CH", "Switzerland", "AS19281", "Quad9 Privacy DNS"),
        ParseEntry("149.112.112.0", 24, "Public DNS / Anycast", "CH", "Switzerland", "AS19281", "Quad9 Privacy DNS"),

        ParseEntry("20.0.0.0", 10, "Public Cloud", "US", "United States", "AS8075", "Microsoft Azure"),
        ParseEntry("40.64.0.0", 10, "Public Cloud", "US", "United States", "AS8075", "Microsoft Azure"),
        ParseEntry("52.96.0.0", 12, "Public Cloud", "US", "United States", "AS8075", "Microsoft Azure"),
        ParseEntry("13.64.0.0", 11, "Public Cloud", "US", "United States", "AS8075", "Microsoft Azure"),
        ParseEntry("13.107.0.0", 16, "Cloud Services", "US", "United States", "AS8068", "Microsoft Corporation"),
        ParseEntry("104.40.0.0", 13, "Public Cloud", "US", "United States", "AS8075", "Microsoft Azure"),

        ParseEntry("3.0.0.0", 9, "Public Cloud", "US", "United States", "AS16509", "Amazon Web Services"),
        ParseEntry("52.0.0.0", 11, "Public Cloud", "US", "United States", "AS16509", "Amazon Web Services"),
        ParseEntry("54.0.0.0", 11, "Public Cloud", "US", "United States", "AS16509", "Amazon Web Services"),
        ParseEntry("18.0.0.0", 9, "Public Cloud", "US", "United States", "AS16509", "Amazon Web Services"),

        ParseEntry("140.82.112.0", 20, "Cloud Platform", "US", "United States", "AS54113", "GitHub, Inc."),
        ParseEntry("192.30.252.0", 22, "Cloud Platform", "US", "United States", "AS54113", "GitHub, Inc."),
        ParseEntry("185.199.108.0", 22, "CDN / Hosting", "US", "United States", "AS54113", "GitHub, Inc. (Fastly)"),
        ParseEntry("151.101.0.0", 16, "CDN / Edge", "US", "United States", "AS54113", "Fastly, Inc."),

        ParseEntry("23.0.0.0", 12, "CDN / Edge", "US", "United States", "AS20940", "Akamai Technologies"),
        ParseEntry("104.64.0.0", 10, "CDN / Edge", "US", "United States", "AS20940", "Akamai Technologies"),

        ParseEntry("17.0.0.0", 8, "Corporate / Cloud", "US", "United States", "AS714", "Apple Inc."),

        ParseEntry("157.240.0.0", 16, "Social / CDN", "US", "United States", "AS32934", "Meta Platforms, Inc."),
        ParseEntry("31.13.64.0", 18, "Social / CDN", "US", "United States", "AS32934", "Meta Platforms, Inc."),

        ParseEntry("138.68.0.0", 16, "Cloud Hosting", "US", "United States", "AS14061", "DigitalOcean, LLC"),
        ParseEntry("159.203.0.0", 16, "Cloud Hosting", "US", "United States", "AS14061", "DigitalOcean, LLC"),
        ParseEntry("167.99.0.0", 16, "Cloud Hosting", "US", "United States", "AS14061", "DigitalOcean, LLC"),

        ParseEntry("185.220.100.0", 22, "Tor Exit Node", "DE", "Germany", "AS208323", "Zwiebelfreunde (Tor Exit)")
    };

    public static IpAttribution Resolve(string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(ipAddress))
            return new IpAttribution { IpAddress = string.Empty, IsPrivateOrLocal = true, Category = "Unknown" };

        if (!IPAddress.TryParse(ipAddress, out var ip))
            return new IpAttribution { IpAddress = ipAddress, IsPrivateOrLocal = false, Category = "Invalid IP" };

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            uint ipInt = ToUInt32(ip);
            foreach (var range in Ipv4Ranges)
            {
                if ((ipInt & range.Mask) == range.Network)
                {
                    bool isPrivate = range.Category is "Loopback" or "Private LAN" or "Link-Local" or "Current Network" or "Carrier-Grade NAT";
                    return new IpAttribution
                    {
                        IpAddress = ipAddress,
                        IsPrivateOrLocal = isPrivate,
                        Category = range.Category,
                        CountryCode = range.CountryCode,
                        CountryName = range.CountryName,
                        Asn = range.Asn,
                        Organization = range.Org,
                        FlagEmoji = range.CountryCode is not null ? GetFlagEmoji(range.CountryCode) : null
                    };
                }
            }

            return new IpAttribution
            {
                IpAddress = ipAddress,
                IsPrivateOrLocal = false,
                Category = "Public Internet",
                CountryCode = null,
                CountryName = "Public WAN",
                Asn = null,
                Organization = "Public IPv4 Endpoint"
            };
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(ip) || ip.ToString() == "::1")
            {
                return new IpAttribution
                {
                    IpAddress = ipAddress,
                    IsPrivateOrLocal = true,
                    Category = "Loopback",
                    Organization = "Localhost IPv6"
                };
            }

            if (ip.IsIPv6LinkLocal)
            {
                return new IpAttribution
                {
                    IpAddress = ipAddress,
                    IsPrivateOrLocal = true,
                    Category = "Link-Local",
                    Organization = "IPv6 Link-Local Address"
                };
            }

            if (ip.IsIPv6Multicast)
            {
                return new IpAttribution
                {
                    IpAddress = ipAddress,
                    IsPrivateOrLocal = true,
                    Category = "Multicast",
                    Organization = "IPv6 Multicast"
                };
            }

            var str = ip.ToString().ToLowerInvariant();
            if (str.StartsWith("2001:4860:") || str.StartsWith("2607:f8b0:"))
            {
                return new IpAttribution { IpAddress = ipAddress, IsPrivateOrLocal = false, Category = "Public Cloud", CountryCode = "US", CountryName = "United States", Asn = "AS15169", Organization = "Google LLC", FlagEmoji = "🇺🇸" };
            }
            if (str.StartsWith("2606:4700:"))
            {
                return new IpAttribution { IpAddress = ipAddress, IsPrivateOrLocal = false, Category = "Cloud / CDN", CountryCode = "US", CountryName = "United States", Asn = "AS13335", Organization = "Cloudflare, Inc.", FlagEmoji = "🇺🇸" };
            }
            if (str.StartsWith("2603:10") || str.StartsWith("2a01:111:"))
            {
                return new IpAttribution { IpAddress = ipAddress, IsPrivateOrLocal = false, Category = "Public Cloud", CountryCode = "US", CountryName = "United States", Asn = "AS8075", Organization = "Microsoft Azure", FlagEmoji = "🇺🇸" };
            }

            return new IpAttribution
            {
                IpAddress = ipAddress,
                IsPrivateOrLocal = false,
                Category = "Public Internet",
                CountryName = "Public IPv6 Endpoint"
            };
        }

        return new IpAttribution { IpAddress = ipAddress, IsPrivateOrLocal = false, Category = "Unknown" };
    }

    public static string GetFlagEmoji(string countryCode)
    {
        if (string.IsNullOrWhiteSpace(countryCode) || countryCode.Length != 2) return "🌐";
        string upper = countryCode.ToUpperInvariant();
        int firstChar = 0x1F1E6 + (upper[0] - 'A');
        int secondChar = 0x1F1E6 + (upper[1] - 'A');
        return char.ConvertFromUtf32(firstChar) + char.ConvertFromUtf32(secondChar);
    }

    private static RangeEntry ParseEntry(string cidrIp, int prefixLen, string cat, string? cc, string? cn, string? asn, string? org)
    {
        var ip = IPAddress.Parse(cidrIp);
        uint ipVal = ToUInt32(ip);
        uint mask = prefixLen == 0 ? 0 : 0xFFFFFFFFu << (32 - prefixLen);
        return new RangeEntry(ipVal & mask, mask, cat, cc, cn, asn, org);
    }

    private static uint ToUInt32(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }
}
