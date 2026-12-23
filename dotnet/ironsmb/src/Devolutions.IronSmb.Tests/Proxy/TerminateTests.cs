using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Proxy;

public class TerminateTests
{
    private static readonly SmbPolicy s_any = new() { AllowAnyShare = true };

    [Fact]
    public async Task InjectsCredentialsAndFiltersEncryptedSessions()
    {
        await using var fixture = ProxyFixture.Terminate(
            new SmbPolicy { Shares = ["data"], PathPrefixes = ["docs"] },
            ProxyFixture.Inbound with { EncryptSessions = true });

        // The client knows only the account of the proxy.
        var session = await fixture.AuthenticateAsync(ProxyFixture.ProxyCredential);
        Assert.True(session.IsEncrypted);
        await RelayTests.DeniedAsync(() => session.ConnectTreeAsync("other"));
        var tree = await session.ConnectTreeAsync("data");
        await ProxyFixture.ReadsAsync(tree, @"docs\real.txt", "the real file");

        // Denials leave the connection up: the proxy answers them itself.
        await RelayTests.DeniedAsync(() => tree.ReadAllBytesAsync("secret.txt"));
        var big = Enumerable.Range(0, 3 * 1024 * 1024).Select(index => (byte)(index % 251)).ToArray();
        await tree.WriteAllBytesAsync(@"docs\big.bin", big);
        Assert.Equal(big, await tree.ReadAllBytesAsync(@"docs\big.bin"));
        Assert.Equal(big, await File.ReadAllBytesAsync(fixture.PathOf("docs/big.bin")));
        var names = new List<string>();
        await foreach (var entry in tree.ListAsync("docs"))
        {
            names.Add(entry.FileName);
        }

        Assert.Contains("big.bin", names);
        await tree.DeleteFileAsync(@"docs\big.bin");
        await session.LogoffAsync();
        await fixture.FinishAsync();
    }

    /// <summary>The account of the server is not one of the proxy's.</summary>
    [Fact]
    public async Task RejectsUnknownUsers()
    {
        await using var fixture = ProxyFixture.Terminate(s_any);
        var error = await Assert.ThrowsAsync<SmbStatusException>(
            () => fixture.AuthenticateAsync(TestServer.Credential));
        Assert.Equal(NtStatus.LogonFailure, error.Status);
        await fixture.FinishAsync();
    }

    [Theory]
    [InlineData(Dialect.Smb202)]
    [InlineData(Dialect.Smb21)]
    [InlineData(Dialect.Smb30)]
    [InlineData(Dialect.Smb302)]
    [InlineData(Dialect.Smb311)]
    public async Task ServesEveryDialect(Dialect dialect)
    {
        await using var fixture = ProxyFixture.Terminate(s_any);
        var session = await fixture.AuthenticateAsync(
            ProxyFixture.ProxyCredential, options => options with { Dialects = [dialect] });
        Assert.Equal(dialect, session.Client.Dialect);
        var tree = await session.ConnectTreeAsync("data");
        await ProxyFixture.ReadsAsync(tree, @"docs\real.txt", "the real file");
        await session.LogoffAsync();
        await fixture.FinishAsync();
    }

    /// <summary>
    /// The refusal of a reauthentication is protected like any other response of the session: the client learns why.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusedReauthenticationsSayWhy(bool encrypts)
    {
        await using var fixture = ProxyFixture.Terminate(
            s_any, ProxyFixture.Inbound with { EncryptSessions = encrypts });
        var session = await fixture.AuthenticateAsync(ProxyFixture.ProxyCredential);
        var refused = await Assert.ThrowsAnyAsync<SmbStatusException>(() => session.ReauthenticateAsync());
        Assert.Equal(NtStatus.RequestNotAccepted, refused.Status);
        await fixture.FinishAsync();
    }

    /// <summary>
    /// A rename may not name a path outside the prefixes: the proxy refuses it itself.
    /// </summary>
    [Fact]
    public async Task PathPrefixesHoldForRenames()
    {
        await using var fixture = ProxyFixture.Terminate(new SmbPolicy { Shares = ["data"], PathPrefixes = ["docs"] });
        var tree = await (await fixture.AuthenticateAsync(ProxyFixture.ProxyCredential)).ConnectTreeAsync("data");
        await RelayTests.DeniedAsync(() => tree.RenameAsync(@"docs\real.txt", "secret.txt", true));
        Assert.Equal("secret", await File.ReadAllTextAsync(fixture.PathOf("secret.txt")));
        await tree.RenameAsync(@"docs\real.txt", @"docs\renamed.txt", false);
        await fixture.FinishAsync();
    }

    [Fact]
    public async Task GoesAsyncAndCancels()
    {
        await using var fixture = ProxyFixture.Terminate(s_any);
        var session = await fixture.AuthenticateAsync(ProxyFixture.ProxyCredential);
        var tree = await session.ConnectTreeAsync("data");
        await using var watcher = await tree.WatchAsync("docs", CompletionFilter.FileName, recursive: false);

        // Longer than the interim delay: the client gets STATUS_PENDING, then the changes.
        var next = watcher.ReadAsync();
        await Task.Delay(1200);
        await tree.WriteAllBytesAsync(@"docs\new.txt", "new"u8.ToArray());
        Assert.Contains((await next).Changes, change => change.FileName == "new.txt");

        // Leaving a pending notification cancels it, through the proxy to the server; the session goes on.
        using var leaving = new CancellationTokenSource(800);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => watcher.ReadAsync(leaving.Token));
        await ProxyFixture.ReadsAsync(tree, @"docs\new.txt", "new");
        await watcher.DisposeAsync();
        await session.LogoffAsync();
        await fixture.FinishAsync();
    }

    /// <summary>The client is offered no larger reads and writes than the server takes.</summary>
    [Fact]
    public async Task OffersWhatTheServerTakes()
    {
        const int MaxIO = 128 * 1024;
        await using var fixture = ProxyFixture.Terminate(
            s_any, server: LocalServer.Start(customize: options => options with { MaxIOSize = MaxIO }));
        var data = new byte[700_000];
        Random.Shared.NextBytes(data);
        await File.WriteAllBytesAsync(fixture.PathOf("large.bin"), data);
        var session = await fixture.AuthenticateAsync(ProxyFixture.ProxyCredential);
        Assert.Equal((uint)MaxIO, session.Client.MaxReadSize);
        var tree = await session.ConnectTreeAsync("data");
        Assert.Equal(data, await tree.ReadAllBytesAsync("large.bin"));
        await tree.WriteAllBytesAsync("copy.bin", data);
        Assert.Equal(data, await File.ReadAllBytesAsync(fixture.PathOf("copy.bin")));
        await fixture.FinishAsync();
    }

    /// <summary>The Rust client through this proxy, as one of the proxy's users.</summary>
    [SkippableTheory]
    [InlineData("2.1")]
    [InlineData("3.0.2")]
    [InlineData("3.1.1")]
    public async Task ServesTheRustClient(string dialect)
    {
        await using var fixture = ProxyFixture.Terminate(new SmbPolicy { Shares = ["data"], PathPrefixes = ["docs"] });
        var content = await RustClientTests.RunAsync(
            fixture.Address, ProxyFixture.User, ProxyFixture.Password, "cat", @"data\docs\real.txt", "--max", dialect);
        Assert.Equal("the real file", content);
        await fixture.FinishAsync();
    }
}
