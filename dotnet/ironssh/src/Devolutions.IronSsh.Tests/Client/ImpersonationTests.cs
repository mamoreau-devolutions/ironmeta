using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronSsh.Crypto;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// An application that impersonates a Windows user while it connects. Windows refuses elliptic curve keys to one that the thread
/// may only identify, and to the anonymous one: "access denied", whenever the bytes of the server were there already, so that the
/// login went on without changing threads.
/// </summary>
[SupportedOSPlatform("windows")]
public class ImpersonationTests
{
    private static readonly UserKey EcdsaKey = UserKey.Generate(KeyType.EcdsaNistP256);

    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.Anonymous)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task ALoginOnTheThreadOfTheCaller(WindowsUserKind kind)
    {
        SkipElsewhere();

        // First as the process's user, to load what the thread needs: it may not be able to open a file.
        await UseAsync(await ConnectAsync());
        Task<SshClient>? connecting = null;
        var (before, after) = (default((string?, TokenImpersonationLevel)), default((string?, TokenImpersonationLevel)));
        WindowsUser.Run(kind, () =>
        {
            before = WindowsUser.Current;
            connecting = ConnectAsync();
            after = WindowsUser.Current;
        });
        Assert.True(connecting!.IsCompleted, "the login changed threads");
        await UseAsync(await connecting);
        Assert.Equal(before, after);
        Assert.NotEqual(TokenImpersonationLevel.None, after.Item2);
    }

    /// <summary>This one follows the login to the other threads, and the connection for as long as it lasts.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task ALoginWithinRunImpersonated(WindowsUserKind kind)
    {
        SkipElsewhere();
        await UseAsync(await LogInAsync());
        using var token = WindowsUser.GetToken(kind);
        await WindowsIdentity.RunImpersonatedAsync(
            token!, async () => await UseAsync(await LogInAsync()));
    }

    /// <summary>
    /// The programs of this side that the server's side reaches are given by name, and Windows finds no host for a user whom the
    /// thread may only identify, nor for the anonymous one: the connections of the server just ended.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.Anonymous)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task ForwardingWithinRunImpersonated(WindowsUserKind kind)
    {
        SkipElsewhere();
        await ForwardAsync(await LogInAsync());
        using var token = GetFlowingToken(kind);
        await WindowsIdentity.RunImpersonatedAsync(token, async () =>
        {
            var user = WindowsUser.Current;
            Assert.NotEqual(TokenImpersonationLevel.None, user.Level);
            await ForwardAsync(await LogInAsync());
            Assert.Equal(user, WindowsUser.Current);
        });
    }

    /// <summary>Set up on a thread that impersonates by itself, which does not follow to where the connections are served.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.Anonymous)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task ForwardingOnTheThreadOfTheCaller(WindowsUserKind kind)
    {
        SkipElsewhere();
        await ForwardAsync(await LogInAsync());
        var client = await LogInAsync();
        Task? forwarding = null;
        WindowsUser.Run(kind, () => forwarding = ForwardAsync(client));
        await forwarding!;
    }

    /// <summary>
    /// The first connection of a process decides whether the system has X25519: it did not, for good, to one that was impersonating.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.Anonymous)]
    public void WhatTheSystemSupportsDoesNotDependOnTheUser(WindowsUserKind kind)
    {
        SkipElsewhere();
        var expected = new SystemX25519KeyAgreement().IsSupported;
        var found = false;
        WindowsUser.Run(kind, () => found = new SystemX25519KeyAgreement().IsSupported);
        Assert.Equal(expected, found);
    }

    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.Anonymous)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public void AKeyOfTheUser(WindowsUserKind kind)
    {
        SkipElsewhere();
        var file = EcdsaKey.ExportOpenSsh();
        Sign(file);
        WindowsUser.Run(kind, () => Sign(file));

        static void Sign(string file)
        {
            using var generated = UserKey.Generate(KeyType.EcdsaNistP256);
            using var key = UserKey.Parse(file);
            Assert.Equal(EcdsaKey.PublicKeyBlob, key.PublicKeyBlob);
            Assert.NotEmpty(key.Sign("ecdsa-sha2-nistp256", [1, 2, 3]));
            Assert.Equal(file.Length, key.ExportOpenSsh().Length);
        }
    }

    /// <summary>A token for <c>RunImpersonated</c>, of the anonymous user too: that of a thread which is it.</summary>
    private static SafeAccessTokenHandle GetFlowingToken(WindowsUserKind kind)
    {
        const uint query = 0x8;
        const uint impersonate = 0x4;
        const uint duplicate = 0x2;
        var token = WindowsUser.GetToken(kind);
        if (token is null)
        {
            WindowsUser.Run(kind, () =>
            {
                if (!OpenThreadToken(GetCurrentThread(), query | impersonate | duplicate, true, out token))
                {
                    throw new Win32Exception();
                }
            });
        }

        return token!;
    }

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool OpenThreadToken(nint thread, uint access, bool openAsSelf, out SafeAccessTokenHandle token);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetCurrentThread();

    private static void SkipElsewhere() => Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");

    private static Stream Serve() => ClientFixture.Serve(ClientFixture.ServerConfig() with { HostKey = EcdsaKey });

    private static Task<SshClient> LogInAsync() =>
        SshClient.ConnectAsync(Serve(), ClientFixture.Options()).WaitAsync(ClientFixture.Limit);

    private static Task<SshClient> ConnectAsync() => SshClient.ConnectAsync(new ImmediateReads(Serve()), ClientFixture.Options());

    /// <summary>All directions: from the server, to an X display, and from here, with a SOCKS proxy too.</summary>
    private static Task ForwardAsync(SshClient client) => ForwardAllAsync(client).WaitAsync(ClientFixture.Limit);

    private static async Task ForwardAllAsync(SshClient client)
    {
        await using (client)
        {
            // Windows finds "localhost" for anyone.
            var host = Dns.GetHostName();
            using var target = new TcpListener(IPAddress.IPv6Any, 0);
            target.Server.DualMode = true;
            target.Start();
            var port = ((IPEndPoint)target.LocalEndpoint).Port;

            var display = client.ForwardX11(new X11Display(host, port, null, 0));
            using var channel = await client.OpenSessionAsync();
            await channel.RequestX11ForwardingAsync(display);
            await channel.ExecuteAsync("xclient");
            Assert.Contains("hello X", await ReceiveAsync(target), StringComparison.Ordinal);

            using var remote = await client.ForwardRemoteAsync("127.0.0.1", 2222, host, port);
            Assert.Equal("forwarded to 127.0.0.1:2222\n", await ReceiveAsync(target));

            foreach (var isDynamic in new[] { false, true })
            {
                var listen = new IPEndPoint(IPAddress.Loopback, 0);
                using var local = isDynamic ? client.ForwardDynamic(listen) : client.ForwardLocal(listen, "echo", 7);
                using var socket = new TcpClient();
                await socket.ConnectAsync((IPEndPoint)local.LocalEndPoint!);
                var stream = socket.GetStream();
                if (isDynamic)
                {
                    await stream.WriteAsync((byte[])[5, 1, 0, 5, 1, 0, 3, 4, .. "echo"u8, 0, 7]);
                    Assert.Equal([5, 0, 5, 0], (await stream.ReadBytesAsync(12))[..4]);
                }

                await stream.WriteAsync("ping"u8.ToArray());
                Assert.Equal("ping"u8.ToArray(), await stream.ReadBytesAsync(4));
            }
        }

        static async Task<string> ReceiveAsync(TcpListener target)
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(1));
            using var accepted = await target.AcceptTcpClientAsync(limit.Token);
            using var reader = new StreamReader(accepted.GetStream(), System.Text.Encoding.Latin1);
            return await reader.ReadToEndAsync(limit.Token);
        }
    }

    /// <summary>With a new key exchange, which the server answers before it runs the command.</summary>
    private static Task UseAsync(SshClient client)
    {
        return RunAsync().WaitAsync(ClientFixture.Limit);

        async Task RunAsync()
        {
            await using (client)
            {
                client.Rekey();
                var result = await client.ExecuteAsync("cat", "hello"u8.ToArray());
                Assert.Equal("hello"u8.ToArray(), result.Output);
            }
        }
    }

    /// <summary>As if the bytes of the peer were always there already: the caller goes on on the same thread.</summary>
    private sealed class ImmediateReads(Stream inner) : StubbornStream(inner)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(
                base.ReadAsync(buffer, cancellationToken).AsTask().WaitAsync(ClientFixture.Limit).GetAwaiter().GetResult());
    }
}
