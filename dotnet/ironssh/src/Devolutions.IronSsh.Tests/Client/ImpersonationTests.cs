using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronSsh.Crypto;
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
        await UseAsync(await SshClient.ConnectAsync(Serve(), ClientFixture.Options()));
        using var token = WindowsUser.GetToken(kind);
        await WindowsIdentity.RunImpersonatedAsync(
            token!, async () => await UseAsync(await SshClient.ConnectAsync(Serve(), ClientFixture.Options())));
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

    private static void SkipElsewhere() => Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");

    private static Stream Serve() => ClientFixture.Serve(ClientFixture.ServerConfig() with { HostKey = EcdsaKey });

    private static Task<SshClient> ConnectAsync() => SshClient.ConnectAsync(new ImmediateReads(Serve()), ClientFixture.Options());

    /// <summary>With a new key exchange, which the server answers before it runs the command.</summary>
    private static async Task UseAsync(SshClient client)
    {
        await using (client)
        {
            client.Rekey();
            var result = await client.ExecuteAsync("cat", "hello"u8.ToArray()).WaitAsync(ClientFixture.Limit);
            Assert.Equal("hello"u8.ToArray(), result.Output);
        }
    }

    /// <summary>As if the bytes of the peer were always there already: the caller goes on on the same thread.</summary>
    private sealed class ImmediateReads(Stream inner) : StubbornStream(inner)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(base.ReadAsync(buffer, cancellationToken).AsTask().GetAwaiter().GetResult());
    }
}
