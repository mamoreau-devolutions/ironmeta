using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kdc;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kdc;

/// <summary>Which KDC is asked, and which one after it.</summary>
public sealed class KdcClientTests
{
    private const string Realm = "EXAMPLE.COM";
    private const string First = "tcp://dc1.example.com:88/";
    private const string Second = "tcp://dc2.example.com:88/";
    private const string Third = "tcp://dc3.example.com:88/";

    private readonly FakeNetwork _network = new();

    [Fact]
    public async Task KeepsTheFirstOneThatAnswers()
    {
        _network.Found[Realm] = [First, Second];
        using var client = Create();
        await AsksAsync(client, Realm, First);
        await AsksAsync(client, Realm, First);
        Assert.Equal(1, _network.Searches);
    }

    [Fact]
    public async Task GoesOnWithTheNextOneAndKeepsThat()
    {
        _network.Found[Realm] = [First, Second];
        _network.Unreachable.Add(First);
        using var client = Create();
        await AsksAsync(client, Realm, First, Second);
        await AsksAsync(client, Realm, Second);
    }

    /// <summary>The name of the realm that the KDC tells is not the one that led to it.</summary>
    [Fact]
    public async Task KeepsWhatWasFoundForTheUsersRealmUnderItsTrueName()
    {
        _network.Found["EXAMPLE"] = [First, Second];
        using var client = Create();
        await AsksAsync(client, "EXAMPLE", First);
        await AsksAsync(client, Realm, First);
        _network.Unreachable.Add(First);
        await AsksAsync(client, Realm, First, Second);
        Assert.Equal(1, _network.Searches);
    }

    [Fact]
    public async Task SearchesAgainWhenNoneIsLeft()
    {
        _network.Found[Realm] = [First, Second];
        using var client = Create();
        await AsksAsync(client, Realm, First);
        _network.Unreachable.UnionWith([First, Second]);
        _network.Found[Realm] = [First, Second, Third];
        await AsksAsync(client, Realm, First, Second, Third);
    }

    [Fact]
    public async Task FailsWhenNoneAnswers()
    {
        _network.Found[Realm] = [First, Second];
        _network.Unreachable.UnionWith([First, Second]);
        using var client = Create();
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => SendAsync(client, Realm));
        Assert.Equal(SecurityError.NoAuthority, error.Error);
        Assert.Equal("the last one", error.InnerException?.Message);
        Assert.Equal([First, Second], _network.Asked);

        _network.Unreachable.Clear();
        _network.Asked.Clear();
        await AsksAsync(client, Realm, First);
    }

    [Fact]
    public async Task FailsWithoutAKdc()
    {
        using var client = Create();
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => SendAsync(client, Realm));
        Assert.Equal(SecurityError.NoAuthority, error.Error);
        Assert.Empty(_network.Asked);
    }

    [Fact]
    public async Task UsesTheConfiguredOneForTheUsersRealmOnly()
    {
        _network.Found[Realm] = [Second];
        _network.Found["OTHER.EXAMPLE"] = [Third];
        using var client = Create(First);
        await AsksAsync(client, "EXAMPLE", First);
        await AsksAsync(client, Realm, First);
        await AsksAsync(client, "OTHER.EXAMPLE", isHome: false, Third);
        await AsksAsync(client, "other.example", isHome: false, Third);

        // Whoever configures one wants no other.
        _network.Unreachable.Add(First);
        for (var round = 0; round < 2; round++)
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => SendAsync(client, Realm));
            Assert.Equal(SecurityError.NoAuthority, error.Error);
            Assert.Equal([First], _network.Asked);
            _network.Asked.Clear();
        }

        Assert.Equal(1, _network.Searches);
    }

    [Fact]
    public async Task DoesNotGoOnOnceCancelled()
    {
        _network.Found[Realm] = [First, Second];
        using var client = Create();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await client.SendAsync(Realm, true, default, new CancellationToken(true)));
        Assert.Equal([First], _network.Asked);
    }

    private KdcClient Create(string? url = null) => new(url is null ? null : new Uri(url), _network, _network);

    private static async Task<string> SendAsync(KdcClient client, string realm, bool isHome = true) =>
        Encoding.ASCII.GetString((await client.SendAsync(realm, isHome, default, default)).Span);

    private Task AsksAsync(KdcClient client, string realm, params string[] expected) =>
        AsksAsync(client, realm, true, expected);

    /// <summary>All but the last one of those that are asked do not answer.</summary>
    private async Task AsksAsync(KdcClient client, string realm, bool isHome, params string[] expected)
    {
        Assert.Equal(expected[^1], await SendAsync(client, realm, isHome));
        Assert.Equal(expected, _network.Asked);
        _network.Asked.Clear();
    }

    /// <summary>Those that answer do so with their URL.</summary>
    private sealed class FakeNetwork : IKdcLocator, IKdcTransport
    {
        internal Dictionary<string, string[]> Found { get; } = [];

        internal HashSet<string> Unreachable { get; } = [];

        internal List<string> Asked { get; } = [];

        internal int Searches { get; private set; }

        public string GetRealm(string domain) => domain;

        public ValueTask<IReadOnlyList<Uri>> FindAsync(string realm, CancellationToken cancellationToken)
        {
            Searches++;
            return new([.. Found.GetValueOrDefault(realm, []).Select(static url => new Uri(url))]);
        }

        public ValueTask<ReadOnlyMemory<byte>> SendAsync(
            Uri kdc, string realm, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
        {
            Asked.Add(kdc.AbsoluteUri);
            cancellationToken.ThrowIfCancellationRequested();
            return Unreachable.Contains(kdc.AbsoluteUri)
                ? throw new KdcUnreachableException("no answer", new IOException("the last one"))
                : new(Encoding.ASCII.GetBytes(kdc.AbsoluteUri));
        }

        public void Dispose()
        {
        }
    }
}
