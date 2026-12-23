using System.Net;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronSspi.Tests;

/// <summary>Whatever a peer sends, the only thing that comes out is a <see cref="SecurityContextException"/>.</summary>
public sealed class HostileInputTests
{
    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesTokensThatAreCutOff(SecurityPackage package)
    {
        var steps = await StepsAsync(package);
        for (var step = 0; step < steps; step++)
        {
            // The first length is that of the token itself.
            for (var (length, whole) = (0, 1); length < whole; length++)
            {
                var error = await Record.ExceptionAsync(() => RunAsync(package, step, token =>
                {
                    whole = token.Length;
                    return token[..Math.Min(length, whole)];
                }));
                Assert.IsType<SecurityContextException>(error);
            }
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task SurvivesAlteredTokens(SecurityPackage package)
    {
        // The lengths and offsets are what matters: values at the ends of their ranges, in place of 1, 2 or 4 bytes.
        byte[] values = [0x00, 0x01, 0x7F, 0x80, 0xFF];
        var random = new Random(20261223);
        var steps = await StepsAsync(package);
        for (var round = 0; round < 3000; round++)
        {
            var error = await Record.ExceptionAsync(() => RunAsync(package, round % steps, token =>
            {
                for (var count = random.Next(1, 4); count > 0 && token.Length != 0; count--)
                {
                    var start = random.Next(token.Length);
                    var size = Math.Min(1 << random.Next(3), token.Length - start);
                    token.AsSpan(start, size).Fill(values[random.Next(values.Length)]);
                }

                return token;
            }));
            Assert.True(error is null or SecurityContextException, error?.ToString());
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ErrorsDoNotTellSecrets(SecurityPackage package)
    {
        const string other = "Another secret 5";
        using var client = Peers.Client(package, new NetworkCredential("alice", other, "EXAMPLE"));
        using var server = Peers.Server(package);
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => Peers.AuthenticateAsync(client, server));
        foreach (var text in new[] { error.ToString(), $"{client}", $"{server}" })
        {
            Assert.DoesNotContain(other, text, StringComparison.Ordinal);
            Assert.DoesNotContain(Peers.Password, text, StringComparison.Ordinal);
        }

        // Neither does the hash of a password that cannot be used.
        const string hash = "$NTLM$:32ed87bd";
        var refused = Assert.Throws<ArgumentException>(() => Peers.Client(package, new NetworkCredential("alice", hash)));
        Assert.DoesNotContain("32ed87bd", refused.ToString(), StringComparison.Ordinal);
    }

    private static async Task<int> StepsAsync(SecurityPackage package)
    {
        var count = 0;
        await RunAsync(package, -1, static token => token, () => count++);
        return count;
    }

    /// <summary>Runs an exchange in which one token, from either side, is another one.</summary>
    private static async Task RunAsync(SecurityPackage package, int step, Func<byte[], byte[]> alter, Action? onToken = null)
    {
        using var client = Peers.Client(package, binding: Peers.Binding);
        using var server = Peers.Server(package, Peers.Binding);
        byte[] token = [];
        for (var index = 0; ; index++)
        {
            var (sender, receiver) = index % 2 == 0 ? (client, server) : (server, client);
            token = (await sender.StepAsync(token)).Token.ToArray();
            if (receiver.IsComplete || (sender.IsComplete && token.Length == 0))
            {
                return;
            }

            onToken?.Invoke();
            token = index == step ? alter(token) : token;
        }
    }
}
