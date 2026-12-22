using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;
using static Devolutions.IronSmb.Tests.Client.FileTests;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>Logins without an account: nobody, and guests.</summary>
public class AnonymousTests
{
    public static TheoryData<Dialect> AllDialects => [.. Dialects.All];

    [Theory]
    [MemberData(nameof(AllDialects))]
    public async Task Anonymous(Dialect dialect)
    {
        // The server requires signing, which such a session cannot do.
        await using var server = Start(new() { RequireSigning = true });
        await AnonymousAsync(server, dialect);
    }

    [SkippableTheory]
    [MemberData(nameof(AllDialects))]
    public async Task WithTheRustServer(Dialect dialect)
    {
        await using var server = await RustServer.StartAsync(
            new() { RequireSigning = true, AllowAnonymous = true });
        await AnonymousAsync(server, dialect);
        await using var guests = await RustServer.StartAsync(new() { UnknownUsersAreGuests = true });
        await GuestsAsync(guests, dialect);
    }

    private static async Task AnonymousAsync(TestServer server, Dialect dialect)
    {
        var client = await server.ConnectAsync(o => o.WithDialectRange(dialect, dialect));
        var session = await client.AuthenticateAsync(SmbCredential.Anonymous);
        Assert.True(session.Info is { IsAnonymous: true, IsGuest: false, Keys: null });
        Assert.Null(session.GetApplicationKey());
        await UseAsync(session);
        await session.ReauthenticateAsync();
        await server.ExpireSessionsAsync();
        await UseAsync(session);
        await session.LogoffAsync();

        // The same connection takes a real user.
        await UseAsync(await client.AuthenticateAsync(TestServer.Credential));
    }

    [Fact]
    public async Task AnonymousIsRefusedUnlessAllowed()
    {
        await using var server = LocalServer.Start();
        var client = await server.ConnectAsync();
        await FailsAsync(NtStatus.LogonFailure, () => client.AuthenticateAsync(SmbCredential.Anonymous));
        await UseAsync(await client.AuthenticateAsync(TestServer.Credential));
    }

    [Theory]
    [MemberData(nameof(AllDialects))]
    public async Task Guests(Dialect dialect)
    {
        await using var server = Start();
        await GuestsAsync(server, dialect);
    }

    private static async Task GuestsAsync(TestServer server, Dialect dialect)
    {
        var client = await server.ConnectAsync(o => o.WithDialectRange(dialect, dialect));
        foreach (var password in new[] { "", "anything" })
        {
            var session = await client.AuthenticateAsync(new SmbCredential("visitor", password));
            Assert.True(session.Info is { IsGuest: true, IsAnonymous: false, Keys: null });
            await UseAsync(session);
        }

        // An account is none.
        await FailsAsync(
            NtStatus.LogonFailure, () => client.AuthenticateAsync(new SmbCredential(TestServer.User, "wrong")));
        Assert.False((await client.AuthenticateAsync(TestServer.Credential)).Info.IsGuest);
    }

    /// <summary>Nothing protects these sessions: what must be protected is not for them, on either side.</summary>
    [Fact]
    public async Task WhatNeedsProtectionIsRefused()
    {
        await using var server = Start(new() { Shares = [new("secret") { Encrypt = true }] });
        var session = await (await server.ConnectAsync()).AuthenticateAsync(SmbCredential.Anonymous);
        await FailsAsync(NtStatus.AccessDenied, () => session.ConnectTreeAsync("secret"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.AddChannelAsync(server.Address));

        foreach (var credential in new[] { SmbCredential.Anonymous, new SmbCredential("visitor", "") })
        {
            var signing = await server.ConnectAsync(o => o with { RequireSigning = true });
            await Assert.ThrowsAsync<SmbProtocolException>(() => signing.AuthenticateAsync(credential));
            var encrypting = await server.ConnectAsync(o => o with { Encryption = EncryptionMode.Required });
            await Assert.ThrowsAsync<SmbProtocolException>(() => encrypting.AuthenticateAsync(credential));
        }

        await using var strict = Start(new() { EncryptSessions = true });
        var client = await strict.ConnectAsync();
        await FailsAsync(NtStatus.AccessDenied, () => client.AuthenticateAsync(SmbCredential.Anonymous));
    }

    /// <summary>A blank form is no anonymous login.</summary>
    [Fact]
    public async Task AnEmptyNameIsAnError()
    {
        await using var server = Start();
        var client = await server.ConnectAsync();
        await Assert.ThrowsAnyAsync<ArgumentException>(() => client.AuthenticateAsync(new SmbCredential("", "")));
        Assert.DoesNotContain("current user", SmbCredential.Anonymous.ToString(), StringComparison.Ordinal);
    }

    private static LocalServer Start(ServerSetup? setup = null) => LocalServer.Start(
        (setup ?? new()) with { AllowAnonymous = true, UnknownUsersAreGuests = true });

    private static async Task UseAsync(SmbSession session)
    {
        Assert.Contains(await session.ListSharesAsync(), share => share.Name == TestServer.Share);
        await using var tree = await session.ConnectTreeAsync(TestServer.Share);
        await tree.WriteAllBytesAsync("a.txt", "some text"u8.ToArray());
        Assert.Equal("some text"u8.ToArray(), await tree.ReadAllBytesAsync("a.txt"));
        await tree.DeleteFileAsync("a.txt");
    }
}
