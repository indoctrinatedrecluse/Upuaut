namespace Upuaut.LogLab.Models;

/// <summary>A bounded line-oriented custom parser; patterns are evaluated with a short timeout.</summary>
public sealed record LogParserProfile(
    string Name,
    string Description,
    string LinePattern,
    IReadOnlyList<LogFieldPattern> Fields);

public sealed record LogFieldPattern(string Name, string Pattern, string GroupName = "value");

public sealed record LogProfileApplyResult(LogDocument Document, int MatchedLines, int SourceLineCount);

public static class BuiltInLogParserProfiles
{
    public static IReadOnlyList<LogParserProfile> All { get; } =
    [
        new(".NET Console Log", "Parses the default Microsoft.Extensions.Logging console format.",
            @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[+-]\d{2}:\d{2})?\s+(?:trce|dbug|info|warn|warning|fail|error|crit|critical)\s+.+$",
            [new("Timestamp", @"^(?<value>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[+-]\d{2}:\d{2})?)"),
             new("Severity", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[+-]\d{2}:\d{2})?\s+(?<value>trce|dbug|info|warn|warning|fail|error|crit|critical)\b"),
             new("Source", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[+-]\d{2}:\d{2})?\s+\S+\s+(?<value>[^\[]+?)(?:\[\d+\])?:"),
             new("EventId", @"\[(?<value>\d+)\]"),
             new("Message", @":\s*(?<value>.*)$")]),

        new("Apache Error Log", "Parses common Apache error-log timestamps, severity labels, client hints, and messages.",
            @"^\[[^\]]+\]\s+\[[^\]]*?(?:emerg|alert|crit|error|warn|notice|info|debug)\]\s+.*$",
            [new("Timestamp", @"^\[(?<value>[^\]]+)\]"),
             new("Severity", @"^\[[^\]]+\]\s+\[[^\]]*?(?<value>emerg|alert|crit|error|warn|notice|info|debug)\]"),
             new("Source", @"\[client (?<value>[^\]]+)\]"),
             new("Message", @"^(?:\[[^\]]+\]\s+)+(?<value>.*)$")]),

        new("Nginx Access Errors", "Parses Nginx/combined access rows with 4xx and 5xx response codes.",
            @"^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+\x22[A-Z]+\s+[^\x22]+\x22\s+[45]\d{2}\b.*$",
            [new("Source", @"^(?<value>\S+)"),
             new("Request", @"\x22(?<value>[A-Z]+\s+[^\x22]+)\x22"),
             new("Severity", @"\x22\s+(?<value>[45]\d{2})\b"),
             new("HttpStatus", @"\x22\s+(?<value>[45]\d{2})\b"),
             new("TimestampText", @"\[(?<value>[^\]]+)\]")]),

        new("Nginx/Apache Combined Access", "Parses standard Nginx & Apache Combined Access logs (Client IP, User, Timestamp, Request, HTTP Status, Bytes Sent, User-Agent).",
            @"^(?<ip>\S+)\s+\S+\s+(?<user>\S+)\s+\[(?<time>[^\]]+)\]\s+\x22(?<req>[A-Z]+\s+[^\x22]+)\x22\s+(?<status>\d{3})\s+(?<bytes>\S+).*$",
            [new("ClientIp", @"^(?<value>\S+)"),
             new("TimestampText", @"\[(?<value>[^\]]+)\]"),
             new("Request", @"\x22(?<value>[A-Z]+\s+[^\x22]+)\x22"),
             new("HttpStatus", @"\x22\s+(?<value>\d{3})\b"),
             new("Severity", @"\x22\s+(?<value>\d{3})\b"),
             new("BytesSent", @"\x22\s+\d{3}\s+(?<value>\S+)"),
             new("UserAgent", @"\x22[^\x22]*\x22\s+\x22(?<value>[^\x22]*)\x22$")]),

        new("IIS W3C Extended Log", "Parses Microsoft IIS W3C Extended web server logs (date, time, s-ip, cs-method, cs-uri-stem, c-ip, sc-status, time-taken).",
            @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+[A-Z]+\s+\S+.*$",
            [new("Timestamp", @"^(?<value>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"),
             new("ServerIp", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?<value>\S+)"),
             new("Method", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+(?<value>[A-Z]+)"),
             new("UriStem", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+[A-Z]+\s+(?<value>\S+)"),
             new("HttpStatus", @"\s+(?<value>\d{3})\s+\d+\s+\d+\s+\d+\s*$"),
             new("Severity", @"\s+(?<value>\d{3})\s+\d+\s+\d+\s+\d+\s*$")]),

        new("RFC 3164 Syslog", "Parses classic month/day/time syslog lines; timestamps omit a year and are retained as text.",
            @"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+.+$",
            [new("SyslogPriority", @"^<(?<value>\d{1,3})>"),
             new("SyslogTimestamp", @"^(?:<\d{1,3}>)?(?<value>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"),
             new("Source", @"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?<value>\S+)"),
             new("Message", @"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+(?:\[\d+\])?:\s*(?<value>.*)$")]),

        new("RFC 5424 Syslog", "Parses modern IETF RFC 5424 structured syslog messages with PRI, version, timestamp, hostname, app-name, procid, msgid, and message.",
            @"^<\d{1,3}>1\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+.*$",
            [new("SyslogPriority", @"^<(?<value>\d{1,3})>"),
             new("Timestamp", @"^<\d{1,3}>1\s+(?<value>\S+)"),
             new("Hostname", @"^<\d{1,3}>1\s+\S+\s+(?<value>\S+)"),
             new("App", @"^<\d{1,3}>1\s+\S+\s+\S+\s+(?<value>\S+)"),
             new("ProcId", @"^<\d{1,3}>1\s+\S+\s+\S+\s+\S+\s+(?<value>\S+)"),
             new("Message", @"^<\d{1,3}>1\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(?:\[[^\]]*\]\s*)?(?<value>.*)$")]),

        new("Windows Firewall Log", "Parses Windows Firewall logging (pfirewall.log): date, time, action (ALLOW/DROP), protocol, src-ip, dst-ip, src-port, dst-port.",
            @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?:ALLOW|DROP)\s+[A-Z0-9]+\s+\S+\s+\S+\s+\d+\s+\d+.*$",
            [new("Timestamp", @"^(?<value>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"),
             new("Action", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?<value>ALLOW|DROP)"),
             new("Severity", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?<value>ALLOW|DROP)"),
             new("Protocol", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?:ALLOW|DROP)\s+(?<value>[A-Z0-9]+)"),
             new("SourceIp", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?:ALLOW|DROP)\s+[A-Z0-9]+\s+(?<value>\S+)"),
             new("DestinationIp", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?:ALLOW|DROP)\s+[A-Z0-9]+\s+\S+\s+(?<value>\S+)"),
             new("SourcePort", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?:ALLOW|DROP)\s+[A-Z0-9]+\s+\S+\s+\S+\s+(?<value>\d+)"),
             new("DestinationPort", @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?:ALLOW|DROP)\s+[A-Z0-9]+\s+\S+\s+\S+\s+\d+\s+(?<value>\d+)")]),

        new("Suricata / Snort Alert", "Parses Suricata and Snort fast.log alert entries with Signature ID, alert message, priority, protocol, and endpoints.",
            @"^.*?\[\*\*\]\s+\[\d+:\d+:\d+\]\s+.*?\s+\[\*\*\]\s+.*?(?:\[Priority:\s*\d+\])?\s*\{[A-Z]+\}\s+\S+\s+->\s+\S+.*$",
            [new("SignatureId", @"\[\*\*\s*\]\s*\[(?<value>\d+:\d+:\d+)\]"),
             new("Message", @"\[\*\*\s*\]\s*\[\d+:\d+:\d+\]\s*(?<value>.*?)\s*\[\*\*\]"),
             new("Priority", @"\[Priority:\s*(?<value>\d+)\]"),
             new("Severity", @"\[Priority:\s*(?<value>\d+)\]"),
             new("Protocol", @"\{(?<value>[A-Z]+)\}"),
             new("Source", @"\{[A-Z]+\}\s+(?<value>\S+)\s+->"),
             new("Destination", @"->\s+(?<value>\S+)")])
    ];
}
