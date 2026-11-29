using Upuaut.Core.Models;
using Upuaut.Scout.Services;
using Xunit;

namespace Upuaut.Tests;

public class PacketConversationDnsTests
{
    [Fact]
    public void Group_PairsDnsQueryAndResponse_CalculatesRtt()
    {
        var now = DateTime.UtcNow;

        var queryFrame = new PacketFrame
        {
            FrameNumber = 1,
            Timestamp = now,
            Protocol = NetworkProtocol.UDP,
            TransportProtocol = NetworkProtocol.UDP,
            SourceIp = "192.168.1.100",
            SourcePort = 53000,
            DestinationIp = "8.8.8.8",
            DestinationPort = 53,
            TotalLength = 64,
            DnsInfo = new DnsMetadata
            {
                TransactionId = 0x1234,
                IsResponse = false,
                Queries = new[] { new DnsQueryRecord { Name = "api.upuaut.net", Type = DnsQueryType.A } }
            }
        };

        var responseFrame = new PacketFrame
        {
            FrameNumber = 2,
            Timestamp = now.AddMilliseconds(24),
            Protocol = NetworkProtocol.UDP,
            TransportProtocol = NetworkProtocol.UDP,
            SourceIp = "8.8.8.8",
            SourcePort = 53,
            DestinationIp = "192.168.1.100",
            DestinationPort = 53000,
            TotalLength = 96,
            DnsInfo = new DnsMetadata
            {
                TransactionId = 0x1234,
                IsResponse = true,
                Queries = new[] { new DnsQueryRecord { Name = "api.upuaut.net", Type = DnsQueryType.A } },
                Answers = new[] { new DnsAnswer { Name = "api.upuaut.net", Type = DnsQueryType.A, Data = "142.250.190.46", Ttl = 300 } },
                ResponseCode = "NOERROR"
            }
        };

        var conversations = PacketConversations.Group(new[] { queryFrame, responseFrame });

        Assert.Single(conversations);
        var conv = conversations[0];
        Assert.NotNull(conv.DnsTransactions);
        Assert.Single(conv.DnsTransactions);

        var tx = conv.DnsTransactions[0];
        Assert.Equal(0x1234, tx.TransactionId);
        Assert.Equal("api.upuaut.net", tx.QueryName);
        Assert.NotNull(tx.Rtt);
        Assert.Equal(24, Math.Round(tx.Rtt.Value.TotalMilliseconds));
        Assert.Single(tx.Answers);
        Assert.Contains("142.250.190.46", tx.Answers[0]);
    }

    [Fact]
    public void Group_UnansweredDnsQuery_MarksNoResponse()
    {
        var now = DateTime.UtcNow;

        var queryFrame = new PacketFrame
        {
            FrameNumber = 1,
            Timestamp = now,
            Protocol = NetworkProtocol.UDP,
            TransportProtocol = NetworkProtocol.UDP,
            SourceIp = "192.168.1.100",
            SourcePort = 53001,
            DestinationIp = "8.8.4.4",
            DestinationPort = 53,
            TotalLength = 64,
            DnsInfo = new DnsMetadata
            {
                TransactionId = 0xABCD,
                IsResponse = false,
                Queries = new[] { new DnsQueryRecord { Name = "dropped.example.com", Type = DnsQueryType.AAAA } }
            }
        };

        var conversations = PacketConversations.Group(new[] { queryFrame });

        Assert.Single(conversations);
        var conv = conversations[0];
        Assert.NotNull(conv.DnsTransactions);
        Assert.Single(conv.DnsTransactions);

        var tx = conv.DnsTransactions[0];
        Assert.Equal(0xABCD, tx.TransactionId);
        Assert.Equal("dropped.example.com", tx.QueryName);
        Assert.Null(tx.Rtt);
        Assert.Equal("NO_RESPONSE", tx.ResponseCode);
    }
}
