using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Discovery;

public class SrvResolverTests
{
    private const string Name = "_ldap._tcp.dc._msdcs.example.com";

    private static readonly SrvRecord First = new("dc1.example.com", 389, 0, 100);
    private static readonly SrvRecord Second = new("dc2.example.com", 3268, 10, 65535);

    [Fact]
    public async Task Records()
    {
        await using var server = new DnsServer();
        server.Add(Name, First, Second);
        Assert.Equal([First, Second], await server.Resolver.ResolveAsync(Name + "."));
        Assert.Equal([First, Second], await server.Resolver.ResolveAsync(Name.ToUpperInvariant()));
        Assert.Empty(await server.Resolver.ResolveAsync("_ldap._tcp.dc._msdcs.example.net"));

        // An alias of an alias; and a target that says "no such service".
        server.Aliases["a.example.com"] = "b.example.com";
        server.Aliases["b.example.com"] = Name;
        Assert.Equal([First, Second], await server.Resolver.ResolveAsync("a.example.com"));
        server.Add("none.example.com", new SrvRecord("", 0, 0, 0));
        Assert.Empty(await server.Resolver.ResolveAsync("none.example.com"));
        await Assert.ThrowsAsync<ArgumentException>(() => server.Resolver.ResolveAsync("a..b").AsTask());
    }

    [Fact]
    public async Task LostAndTruncatedDatagrams()
    {
        await using var server = new DnsServer { Lost = 1 };
        SrvRecord[] many = [.. Enumerable.Range(0, 300).Select(i => new SrvRecord($"dc{i}.example.com", 389, 0, i))];
        server.Add(Name, many);
        Assert.Equal(many, await server.Resolver.ResolveAsync(Name));
        Assert.Equal([$"udp {Name}", $"tcp {Name}"], server.Queries);
    }

    /// <summary>Through a tunnel, with TCP only.</summary>
    [Fact]
    public async Task ThroughAConnector()
    {
        await using var server = new DnsServer();
        server.Add(Name, First);
        var connector = new RecordingConnector((_, _) => server.Address);
        var resolver = new DnsSrvResolver
        { Servers = [new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53)], Connector = connector };
        Assert.Equal([First], await resolver.ResolveAsync(Name));
        Assert.Equal(["192.0.2.1:53"], connector.Calls);
        Assert.Equal([$"tcp {Name}"], server.Queries);
    }

    /// <summary>Some servers do not know private names, and some do not answer.</summary>
    [Fact]
    public async Task SeveralServers()
    {
        await using var ignorant = new DnsServer();
        await using var silent = new DnsServer { Lost = int.MaxValue };
        await using var refusing = new DnsServer { Refusal = 5 };
        await using var informed = new DnsServer { Lost = 1 };
        informed.Add(Name, First);
        var timeout = TimeSpan.FromSeconds(3);
        async Task<IReadOnlyList<SrvRecord>> ResolveAsync(params DnsServer[] servers) =>
            await new DnsSrvResolver
            { Servers = [.. servers.Select(s => s.Address)], Timeout = timeout }.ResolveAsync(Name);

        Assert.Equal([First], await ResolveAsync(ignorant, silent, refusing, informed));
        Assert.Empty(await ResolveAsync(ignorant, refusing));
        Assert.Contains(
            "code 5",
            (await Assert.ThrowsAsync<IOException>(() => ResolveAsync(refusing))).Message, StringComparison.Ordinal);
        Assert.Contains(
            "in time",
            (await Assert.ThrowsAsync<IOException>(() => ResolveAsync(silent))).Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<IOException>(() => ResolveAsync());
        using var cancelled = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => silent.Resolver.ResolveAsync(Name, cancelled.Token).AsTask());
    }

    /// <summary>An answer to another query, sent to be taken for the right one, is skipped.</summary>
    [Fact]
    public async Task ForgedAnswers()
    {
        await using var server = new DnsServer();
        server.Add(Name, First);
        server.Alter = answer =>
        {
            byte[] Change(int index) => [.. answer.Select((value, i) => i == index ? (byte)(value ^ 1) : value)];
            byte[] query = [.. answer];
            query[2] &= 0x7F;

            // Another ID, another name, another type, no response, cut short.
            return [Change(1), Change(14), Change(12 + Name.Length + 2 + 1), query, answer[..11], [], answer];
        };
        Assert.Equal([First], await server.Resolver.ResolveAsync(Name));
    }

    [Fact]
    public void MalformedAnswers()
    {
        var query = DnsMessage.Query(7, Name);
        byte[] answer =
        [
            .. query, 0xC0, 12, 0, 33, 0, 1, 0, 0, 0, 9, 0, 12, 0, 1, 0, 2, 1, 133,
            3, (byte)'d', (byte)'c', (byte)'1', 0xC0, 33,
        ];
        answer[2] |= 0x80;
        answer[7] = 1;
        Assert.True(DnsMessage.IsResponseTo(answer, query, Name));
        Assert.Equal(new SrvRecord("dc1.example.com", 389, 1, 2), Assert.Single(DnsMessage.Read(answer, Name).Records));
        for (var length = query.Length; length < answer.Length; length++)
        {
            Assert.Throws<IOException>(() => DnsMessage.Read(answer.AsSpan(0, length), Name));
        }

        var random = new Random(1);
        for (var round = 0; round < 20_000; round++)
        {
            var mutated = (byte[])answer.Clone();
            mutated[random.Next(3, mutated.Length)] = (byte)random.Next(256);
            mutated[random.Next(3, mutated.Length)] = (byte)random.Next(256);
            try
            {
                DnsMessage.Read(mutated, Name);
            }
            catch (IOException)
            {
            }
        }
    }
}

/// <summary>Connects to where the test says, and records where the client wanted to go.</summary>
internal sealed class RecordingConnector(Func<string, int, IPEndPoint?> map) : IStreamConnector
{
    public List<string> Calls { get; } = [];

    /// <summary>Completes a connection, for example with credentials.</summary>
    public Func<string, ConnectedStream, ConnectedStream> Complete { get; init; } = (_, stream) => stream;

    public async ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default)
    {
        lock (Calls)
        {
            Calls.Add($"{host}:{port}");
        }

        // The error of an application's own tunnel, of a type the client does not know.
        var target = map(host, port) ?? throw new InvalidOperationException($"the gateway cannot reach {host}");
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await socket.ConnectAsync(target, cancellationToken);
        return Complete(host, new ConnectedStream(new NetworkStream(socket, ownsSocket: true)));
    }
}
