using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests;

/// <summary>The two sides of the exchanges in the tests, and their account, which exists only here.</summary>
internal static class Peers
{
    internal const string Password = "Correct horse 9 battery é";

    /// <summary>An address: SPNEGO in sspi-rs goes straight to NTLM then, instead of looking for a KDC.</summary>
    internal const string TargetName = "host/192.0.2.1";

    internal static byte[] Binding => Encoding.ASCII.GetBytes("tls-server-end-point:0123456789abcdef");

    internal static NetworkCredential Account => new("alice", Password, "EXAMPLE");

    internal static ClientSecurityOptions ClientOptions(
        SecurityPackage package,
        NetworkCredential? credential = null,
        byte[]? binding = null,
        bool dceStyle = false,
        bool sign = true,
        bool encrypt = true) => new()
        {
            Package = package,
            Credential = credential ?? Account,
            TargetName = TargetName,
            ChannelBinding = binding,
            DceStyle = dceStyle,
            Sign = sign,
            Encrypt = encrypt,
        };

    internal static ServerSecurityOptions ServerOptions(
        SecurityPackage package, byte[]? binding = null, bool requireBinding = false, bool dceStyle = false) => new()
        {
            Package = package,
            Accounts = [Account],
            ChannelBinding = binding,
            RequireChannelBinding = requireBinding,
            DceStyle = dceStyle,
        };

    internal static ISecurityContext Client(
        SecurityPackage package, NetworkCredential? credential = null, byte[]? binding = null, bool dceStyle = false) =>
        Client(ClientOptions(package, credential, binding, dceStyle));

    /// <summary>A client without a KDC.</summary>
    internal static ISecurityContext Client(ClientSecurityOptions options) =>
        ManagedSecurityContext.CreateClient(options, static () => new NoKdc());

    internal static ISecurityContext Server(
        SecurityPackage package, byte[]? binding = null, bool requireBinding = false, bool dceStyle = false) =>
        ManagedSecurityContext.CreateServer(ServerOptions(package, binding, requireBinding, dceStyle));

    /// <summary>Runs an exchange to its end on both sides.</summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    /// <param name="alterClientToken">Is given the number and the bytes of each of the client's tokens.</param>
    internal static async Task AuthenticateAsync(
        ISecurityContext client, ISecurityContext server, Action<int, byte[]>? alterClientToken = null)
    {
        byte[] token = [];
        for (var index = 0; index < 5; index++)
        {
            if (!client.IsComplete)
            {
                token = (await client.StepAsync(token)).Token.ToArray();
                alterClientToken?.Invoke(index, token);
            }

            if (server.IsComplete)
            {
                break;
            }

            token = (await server.StepAsync(token)).Token.ToArray();
        }

        if (!client.IsComplete && token.Length != 0)
        {
            _ = await client.StepAsync(token);
        }

        Assert.True(client.IsComplete);
        Assert.True(server.IsComplete);
    }

    /// <summary>Protects messages in every way, both ways, more than once.</summary>
    internal static void ExchangeMessages(ISecurityContext client, ISecurityContext server)
    {
        for (var round = 0; round < 3; round++)
        {
            foreach (var (sender, receiver) in new[] { (client, server), (server, client) })
            {
                Exchange(sender, receiver, "header"u8.ToArray(), "a secret body"u8.ToArray(), "trailer"u8.ToArray());
                Exchange(sender, receiver, [], [1], []);
                Exchange(sender, receiver, [], [], [7]);
                receiver.VerifySignature("signed"u8, sender.Sign("signed"u8));
                receiver.VerifySignature(default, sender.Sign(default));
                Assert.Equal("wrapped"u8.ToArray(), receiver.Unwrap(sender.Wrap("wrapped"u8), out var encrypted));
                Assert.True(encrypted);
            }
        }
    }

    private static void Exchange(ISecurityContext sender, ISecurityContext receiver, byte[] prefix, byte[] data, byte[] suffix)
    {
        var clear = data.ToArray();
        var token = sender.Seal(prefix, data, suffix);
        if (data.Length > 4)
        {
            Assert.NotEqual(clear, data);
        }

        Assert.Equal(sender.Sizes.SecurityTrailer, token.Length);
        receiver.Unseal(prefix, data, suffix, token);
        Assert.Equal(clear, data);
    }
}

/// <summary>A network without a KDC.</summary>
internal sealed class NoKdc : IKdcClient
{
    public string GetRealm(string domain) => domain.ToUpperInvariant();

    public ValueTask<ReadOnlyMemory<byte>> SendAsync(
        string realm, bool isHome, ReadOnlyMemory<byte> message, CancellationToken cancellationToken) =>
        throw SspiError.NoAuthority("there is no KDC");

    public void Dispose()
    {
    }
}

/// <summary>A clock that stands still.</summary>
internal sealed class FixedClock(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}
