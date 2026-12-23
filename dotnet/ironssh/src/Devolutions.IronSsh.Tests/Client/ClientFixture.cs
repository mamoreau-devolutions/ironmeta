using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Server;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>What the tests of the client share: a server in memory, and a login for it.</summary>
internal static class ClientFixture
{
    public static readonly UserKey HostKey = UserKey.Generate(NativeAlgorithms.Ed25519);

    /// <summary>For what must not hang. Long, as the machine may be busy with much else.</summary>
    public static readonly TimeSpan Limit = TimeSpan.FromMinutes(2);

    /// <summary>A server that takes <c>user</c> with <c>secret</c>, and these keys.</summary>
    public static ServerConfig ServerConfig(params UserKey[] keys) => new(HostKey)
    {
        Algorithms = NativeAlgorithms.Default,
        Passwords = [new UserSecret("user", "secret")],
        AuthorizedKeys = [.. keys.Select(key => ("user", key.PublicKeyBlob))],
        DirectTcpipTargets = [("echo", 7)],
        DirectStreamlocalTargets = ["/run/echo.sock"],
        AllowTcpipForward = true,
        AllowStreamlocalForward = true,
        AllowAgentForwarding = true,
        AllowX11Forwarding = true,
    };

    public static SshClientOptions Options(string? password = "secret", params UserKey[] keys) => new(
        new ClientCredentials("user") { Password = password, PrivateKeys = keys }, new HostKeyPolicy.AcceptAny());

    /// <summary>The client's end of a connection to a test server.</summary>
    public static DuplexStream Serve(
        ServerConfig? config = null,
        Func<string, Stream, bool>? subsystems = null,
        int capacity = 256 * 1024,
        Func<ServerConfig, SshServer>? server = null)
    {
        var (client, stream) = DuplexStream.Create(capacity);
        config ??= ServerConfig();
        _ = Task.Run(() => (server?.Invoke(config) ?? new SshServer(config, subsystems)).ServeAsync(stream));
        return client;
    }

    public static Task<SshClient> ConnectAsync(ServerConfig? config = null, SshClientOptions? options = null) =>
        SshClient.ConnectAsync(Serve(config), options ?? Options()).WaitAsync(Limit);

    /// <summary>Runs a command, and gives what it prints and its exit status.</summary>
    public static async Task<(string Output, uint? Status)> RunAsync(this SshClient client, string command)
    {
        var result = await client.ExecuteAsync(command).WaitAsync(Limit);
        return (Encoding.UTF8.GetString(result.Output), result.Exit.Status);
    }

    /// <summary>What is left to read.</summary>
    public static async Task<string> ReadToEndAsync(this Stream stream)
    {
        using var copy = new MemoryStream();
        await stream.CopyToAsync(copy).WaitAsync(Limit);
        return Encoding.UTF8.GetString(copy.ToArray());
    }

    public static async Task<byte[]> ReadBytesAsync(this Stream stream, int count)
    {
        var buffer = new byte[count];
        await stream.ReadExactlyAsync(buffer).AsTask().WaitAsync(Limit);
        return buffer;
    }
}

/// <summary>A server that hands its events to the test, reads nothing in the meantime, and writes all its output at once.</summary>
internal static class ScriptedServer
{
    /// <summary>The client's end of a connection. The server closes its own when the handler returns false.
    /// <c>Ended</c> gives the error that ended it, if any.</summary>
    public static (DuplexStream Client, Task<Exception?> Ended) Start(
        Func<ServerConnector, ServerEvent, Task<bool>> handle, ServerConfig? config = null, int capacity = 256 * 1024)
    {
        var (client, stream) = DuplexStream.Create(capacity);
        return (client, ServeAsync(stream, handle, config));
    }

    /// <summary>The same on a stream.</summary>
    public static Task<Exception?> ServeAsync(
        Stream stream, Func<ServerConnector, ServerEvent, Task<bool>> handle, ServerConfig? config = null) =>
        Task.Run(async () =>
        {
            await using (stream)
            {
                using var server = new ServerConnector(config ?? ClientFixture.ServerConfig());
                var buffer = new byte[64 * 1024];
                while (true)
                {
                    var isOpen = true;
                    while (server.TryGetEvent(out var received))
                    {
                        isOpen &= await handle(server, received);
                    }

                    try
                    {
                        await stream.WriteAsync(server.TakeOutput());
                    }
                    catch (IOException)
                    {
                        // The client left; what it sent before is still there.
                    }

                    try
                    {
                        var count = isOpen ? await stream.ReadAsync(buffer) : 0;
                        if (count == 0)
                        {
                            return (Exception?)null;
                        }

                        server.Receive(buffer.AsSpan(0, count));
                    }
                    catch (Exception e) when (e is IOException or SshConnectionException)
                    {
                        // What came right before the goodbye.
                        while (server.TryGetEvent(out var received))
                        {
                            await handle(server, received);
                        }

                        return e;
                    }
                }
            }
        });

    /// <summary>A client of such a server, whose handler ends the connection by returning false.</summary>
    public static Task<SshClient> ConnectAsync(Func<ServerConnector, ServerEvent, bool> handle) =>
        SshClient.ConnectAsync(Start((server, received) => Task.FromResult(handle(server, received))).Client, ClientFixture.Options());
}
