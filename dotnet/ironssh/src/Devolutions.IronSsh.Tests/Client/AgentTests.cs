using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The client of an SSH agent, against one in memory.</summary>
public sealed class AgentTests : IDisposable
{
    private readonly UserKey _ed25519 = UserKey.Generate(NativeAlgorithms.Ed25519);
    private readonly UserKey _other = UserKey.Generate(NativeAlgorithms.Ed25519);
    private readonly UserKey _rsa = new(KeyType.Rsa.Generate());

    /// <summary>How the agent answers a request to sign.</summary>
    internal enum Behaviour
    {
        Sign,

        /// <summary>As for a key whose use the user did not confirm.</summary>
        Refuse,

        /// <summary>Signs with SHA-1, <c>ssh-rsa</c>, whatever the flags, as old agents do.</summary>
        IgnoreRsaFlags,

        /// <summary>Announces an answer of 16 MiB.</summary>
        Oversized,
    }

    public void Dispose()
    {
        _ed25519.Dispose();
        _other.Dispose();
        _rsa.Dispose();
    }

    [Fact]
    public async Task ListsKeysAndSigns()
    {
        using var agent = new SshAgent(Serve((_ed25519, Behaviour.Sign), (_rsa, Behaviour.Sign)));
        var identities = await agent.GetIdentitiesAsync();
        Assert.Equal([_ed25519.PublicKeyBlob, _rsa.PublicKeyBlob], identities.Select(identity => identity.PublicKey));
        Assert.Equal(["mock ssh-ed25519", "mock ssh-rsa"], identities.Select(identity => identity.Comment));

        // Ed25519 signatures are deterministic: the agent's is the one made here.
        Assert.Equal(
            _ed25519.Sign("ssh-ed25519", "data"u8),
            await agent.SignAsync(_ed25519.PublicKeyBlob, "data"u8.ToArray(), "ssh-ed25519"));

        // The flags for RSA select the hash. At the same time, each request gets its own answer.
        string[] algorithms = ["rsa-sha2-256", "rsa-sha2-512"];
        var signatures = await Task.WhenAll(Enumerable.Range(0, 20)
            .Select(i => agent.SignAsync(_rsa.PublicKeyBlob, "data"u8.ToArray(), algorithms[i % 2])));
        Assert.All(signatures, (signature, i) => Assert.Equal(_rsa.Sign(algorithms[i % 2], "data"u8), signature));
    }

    [Fact]
    public async Task RefusalsAndBadAnswersAreErrors()
    {
        using var agent = new SshAgent(Serve(
            (_ed25519, Behaviour.Refuse), (_rsa, Behaviour.IgnoreRsaFlags), (_other, Behaviour.Oversized)));
        async Task<string> FailAsync(UserKey key, string algorithm)
        {
            var error = await Assert.ThrowsAsync<SshException>(
                () => agent.SignAsync(key.PublicKeyBlob, "d"u8.ToArray(), algorithm).WaitAsync(ClientFixture.Limit));
            Assert.Equal(SshError.Agent, error.Error);
            return error.Message;
        }

        Assert.Contains("refused", await FailAsync(_ed25519, "ssh-ed25519"));
        Assert.Contains("`ssh-rsa`", await FailAsync(_rsa, "rsa-sha2-256"));
        Assert.Contains("bytes", await FailAsync(_other, "ssh-ed25519"));

        // What is left of that answer must not be taken for the next one.
        Assert.Contains("earlier", await FailAsync(_ed25519, "ssh-ed25519"));

        // One that is gone.
        var (client, server) = DuplexStream.Create();
        await server.DisposeAsync();
        using var gone = new SshAgent(client);
        var error = await Assert.ThrowsAsync<SshException>(() => gone.GetIdentitiesAsync());
        Assert.Equal(SshError.Agent, error.Error);
    }

    [Fact]
    public async Task NoAgent()
    {
        var error = await Assert.ThrowsAsync<SshException>(() => SshAgent.ConnectAsync(
            OperatingSystem.IsWindows() ? @"\\.\pipe\ironssh-no-such-agent" : "/nonexistent/agent.sock"));
        Assert.Equal(SshError.Agent, error.Error);
    }

    /// <summary>A key that the agent refuses, one that the server does not know, then the right one.</summary>
    [Fact]
    public async Task Login()
    {
        using var agent = new SshAgent(Serve(
            (_other, Behaviour.Refuse), (_rsa, Behaviour.Sign), (_ed25519, Behaviour.Sign)));
        await using var client = await ClientFixture.ConnectAsync(
            ClientFixture.ServerConfig(_ed25519), ClientFixture.Options(null) with { Agent = agent });
        Assert.Equal(("agent\n", 0u), await client.RunAsync("echo agent"));
    }

    [Fact]
    public async Task Forwarding()
    {
        await using var client = await ClientFixture.ConnectAsync();

        // Without an agent of this side, the channel leads nowhere.
        Assert.Equal(("agent unavailable\n", 2u), await ListAsync());
        client.ForwardAgent(_ => ValueTask.FromResult<Stream>(Serve((_ed25519, Behaviour.Sign), (_rsa, Behaviour.Sign))));
        Assert.Equal(("mock ssh-ed25519\nmock ssh-rsa\n", 0u), await ListAsync());

        // A session that did not ask gets none.
        Assert.Equal(("no agent\n", 2u), await client.RunAsync("ssh-add -l"));

        async Task<(string, uint?)> ListAsync()
        {
            using var channel = await client.OpenSessionAsync();
            await channel.RequestAgentForwardingAsync();
            await channel.ExecuteAsync("ssh-add -l");
            var output = await channel.StandardOutput.ReadToEndAsync();
            return (output, (await channel.WaitForExitAsync()).Status);
        }
    }

    /// <summary>An agent with these keys, and the stream to it.</summary>
    internal static DuplexStream Serve(params (UserKey Key, Behaviour Behaviour)[] keys)
    {
        var (client, server) = DuplexStream.Create();
        _ = Task.Run(async () =>
        {
            await using (server)
            {
                try
                {
                    while (true)
                    {
                        var length = BinaryPrimitives.ReadInt32BigEndian(await server.ReadBytesAsync(4));
                        await server.WriteAsync(Answer(await server.ReadBytesAsync(length), keys));
                    }
                }
                catch (IOException)
                {
                }
            }
        });
        return client;
    }

    private static byte[] Answer(byte[] message, (UserKey Key, Behaviour Behaviour)[] keys)
    {
        var reply = new WireWriter();
        var reader = new WireReader(message);
        if (reader.ReadByte() == 11)
        {
            reply.WriteByte(12);
            reply.WriteUInt32BigEndian((uint)keys.Length);
            foreach (var (key, _) in keys)
            {
                reply.WriteSshBytes(key.PublicKeyBlob);
                reply.WriteSshBytes(Encoding.UTF8.GetBytes($"mock {key.KeyType.Name}"));
            }
        }
        else
        {
            var blob = reader.ReadSshBytes().ToArray();
            var data = reader.ReadSshBytes();
            var flags = reader.ReadUInt32BigEndian();
            var (key, behaviour) = keys.Single(entry => entry.Key.PublicKeyBlob.AsSpan().SequenceEqual(blob));
            var algorithm = flags switch
            {
                2 => "rsa-sha2-256",
                4 => "rsa-sha2-512",
                _ => key.KeyType.Name,
            };
            switch (behaviour)
            {
                case Behaviour.Refuse:
                    reply.WriteByte(5);
                    break;
                case Behaviour.Oversized:
                    return [1, 0, 0, 0];
                case Behaviour.Sign:
                    reply.WriteByte(14);
                    reply.WriteSshBytes(key.Sign(algorithm, data));
                    break;
                case Behaviour.IgnoreRsaFlags:
                    // Another signature with that name is all that the client sees.
                    var signature = new WireWriter();
                    signature.WriteSshBytes("ssh-rsa"u8);
                    signature.WriteSshBytes(new byte[256]);
                    reply.WriteByte(14);
                    reply.WriteSshBytes(signature.ToArray());
                    break;
            }
        }

        var body = reply.ToArray();
        var framed = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32BigEndian(framed, body.Length);
        body.CopyTo(framed, 4);
        return framed;
    }
}
