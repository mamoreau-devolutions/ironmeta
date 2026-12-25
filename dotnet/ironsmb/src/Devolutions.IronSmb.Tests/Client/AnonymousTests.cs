using System.Net;
using Devolutions.IronMeta.Security;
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

    /// <summary>Clients that use NTLM without SPNEGO.</summary>
    [Fact]
    public async Task RawNtlm()
    {
        await using var server = LocalServer.Start(new() { UnknownUsersAreGuests = true, Users = s_twoDomains });
        await RawNtlmAsync(server);
    }

    [SkippableFact]
    public async Task RawNtlmWithTheRustServer()
    {
        await using var server = await RustServer.StartAsync(
            new() { UnknownUsersAreGuests = true, Users = s_twoDomains });
        await RawNtlmAsync(server);
    }

    private static readonly (string, string)[] s_twoDomains = [(@"ONE\alice", "first"), (@"TWO\alice", "second")];

    private static async Task RawNtlmAsync(TestServer server)
    {
        static SmbCredential Raw(string user, string password) =>
            new(user, password) { Package = SecurityPackage.Ntlm };
        var client = await server.ConnectAsync();
        foreach (var credential in new[] { Raw(@"ONE\alice", "first"), Raw(@"TWO\ALICE", "second") })
        {
            var session = await client.AuthenticateAsync(credential);
            Assert.False(session.Info.IsGuest);
            await UseAsync(session);
        }

        foreach (var credential in new[] { Raw(@"ONE\alice", "second"), Raw(@"THREE\alice", "first") })
        {
            await FailsAsync(NtStatus.LogonFailure, () => client.AuthenticateAsync(credential));
        }

        var guest = await client.AuthenticateAsync(Raw("visitor", "anything"));
        Assert.True(guest.Info.IsGuest);
        await UseAsync(guest);
    }

    /// <summary>The client is the account whose password it knows.</summary>
    [Theory]
    [InlineData(SecurityPackage.Negotiate)]
    [InlineData(SecurityPackage.Ntlm)]
    public async Task TheAccountIsThatOfThePassword(SecurityPackage package)
    {
        await using var server = LocalServer.Start(
            new() { UnknownUsersAreGuests = true },
            options => options with
            {
                Accounts = [new NetworkCredential(@"A\alice", "first"), new NetworkCredential("alice", "second", "B")],
            });
        var client = await server.ConnectAsync();
        async Task<SmbSession> LogInAsync(string user, string password) =>
            await client.AuthenticateAsync(new SmbCredential(user, password) { Package = package });

        Assert.False((await LogInAsync("alice", "first")).Info.IsGuest);
        Assert.False((await LogInAsync(@"B\alice", "second")).Info.IsGuest);
        await FailsAsync(NtStatus.LogonFailure, () => LogInAsync("alice", "second"));
        await FailsAsync(NtStatus.LogonFailure, () => LogInAsync(@"B\alice", "first"));
        var session = await LogInAsync("alice", "first");
        await FailsAsync(
            NtStatus.AccessDenied,
            () => session.ReauthenticateAsync(new SmbCredential(@"B\alice", "second") { Package = package }));
    }

    /// <summary>A name without a domain is the first account of that name, and nobody else.</summary>
    [Theory]
    [InlineData(SecurityPackage.Negotiate)]
    [InlineData(SecurityPackage.Ntlm)]
    public async Task ANameWithoutADomainIsTheFirstAccount(SecurityPackage package)
    {
        await using var server = LocalServer.Start(
            new(),
            options => options with
            {
                Accounts =
                [
                    new NetworkCredential("alice", "Passw0rd!", "EXAMPLE"),
                    new NetworkCredential("bob", "first", "EXAMPLE"),
                    new NetworkCredential("bob", "second", "OTHER"),
                ],
            });
        var client = await server.ConnectAsync();
        SmbCredential Of((string User, string Password) login) =>
            new(login.User, login.Password) { Package = package };
        var first = (@"EXAMPLE\bob", "first");
        var second = (@"OTHER\bob", "second");

        // Who logs in, and is then also this account but not that one.
        foreach (var (login, same, another) in new[]
        {
            (("bob", "first"), first, second),
            (("BOB", "first"), first, second),
            (first, ("bob", "first"), second),
            (second, (@"other\BOB", "second"), first),
        })
        {
            var session = await client.AuthenticateAsync(Of(login));
            await session.ReauthenticateAsync(Of(same));
            await FailsAsync(NtStatus.AccessDenied, () => session.ReauthenticateAsync(Of(another)));
        }

        foreach (var login in new[]
        {
            ("bob", "second"),
            (@"EXAMPLE\bob", "second"),
            (@"OTHER\bob", "first"),
            (@"THIRD\bob", "first"),
            (@"THIRD\bob", "second"),
            (@"OTHER\alice", "Passw0rd!"),
            ("alice", "first"),
        })
        {
            await FailsAsync(NtStatus.LogonFailure, () => client.AuthenticateAsync(Of(login)));
        }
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
