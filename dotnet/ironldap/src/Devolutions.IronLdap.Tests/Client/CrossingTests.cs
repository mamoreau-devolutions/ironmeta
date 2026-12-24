using System.Net;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Tests.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <summary>What happens at the same time on a connection.</summary>
public class CrossingTests
{
    private static readonly LdapClientOptions Options = new()
    {
        ServerName = "dc.example.com",
        AllowCleartextPassword = true,
    };

    private static readonly LdapAuthentication Admin = LdapAuthentication.Simple("cn=admin", "secret");

    private static readonly SearchRequest Everything =
        new("DC=example,DC=com", SearchScope.WholeSubtree, new Filter.Present("cn"));

    private static readonly SearchResultEntry Entry = new("CN=a", [new PartialAttribute("cn", "a")]);

    private static ExtendedResponse Me => new(LdapResult.Success, null, "u:me"u8.ToArray());

    private static ExtendedResponse Notice => new(
        new LdapResult(ResultCode.Unavailable, "shutting down"),
        ExtendedOids.NoticeOfDisconnection);

    private static Task<T> Soon<T>(Task<T> task) => task.WaitAsync(ScriptedServer.Patience);

    private static Task Soon(Task task) => task.WaitAsync(ScriptedServer.Patience);

    private static LdapAuthentication Alice(Func<ClientSecurityOptions, ISecurityContext>? context = null) =>
        LdapAuthentication.Sasl(new LdapCredentials
        {
            Credential = new NetworkCredential("alice", "password"),
            ServicePrincipalName = "ldap/dc.example.com",
            SecurityContextFactory = new ScriptedFactory(context),
        });

    /// <summary>
    /// What is sent during a bind waits for its end: the server takes everything after a bind with a security layer for
    /// encrypted.
    /// </summary>
    [Fact]
    public async Task RequestsWaitForTheEndOfABind()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(Options);
        await using var closing = client;
        var search = client.Search(Everything);
        var searchId = await server.ReceiveAsync<SearchRequest>();
        var binding = client.BindAsync(Alice());
        using var acceptor = Acceptor.Spnego(
            new ServerSecurityOptions { Accounts = [new NetworkCredential("alice", "password")] },
            ScriptedFactory.Instance);
        var message = await server.ReceiveAsync();

        // During the bind: a request given up, another, and one given up before it leaves.
        search.Dispose();
        var asking = client.WhoAmIAsync();
        client.Search(Everything).Dispose();
        while (true)
        {
            var bind = Assert.IsType<BindRequest>(message.ProtocolOp);
            var token = Assert.IsType<BindAuthentication.Sasl>(bind.Authentication).Credentials;
            var step = await acceptor.StepAsync(token ?? []);
            var code = step.Client is null ? ResultCode.SaslBindInProgress : ResultCode.Success;
            await server.SendAsync(message.MessageId, new BindResponse(new LdapResult(code), step.Token));
            if (step.Client is not null)
            {
                break;
            }

            message = await server.ReceiveAsync();
        }

        server.Layer = acceptor.TakeLayer();
        await Soon(binding);
        Assert.Equal(new AbandonRequest(searchId), (await server.ReceiveAsync()).ProtocolOp);
        await server.SendAsync(await server.ReceiveAsync<ExtendedRequest>(), Me);
        Assert.Equal("u:me", await Soon(asking));
    }

    /// <summary>They go out after a refused bind too, and fail when the connection closes during one.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RequestsAfterABindThatFails(bool isAnswered)
    {
        var (client, server) = await ScriptedServer.ConnectAsync(Options);
        await using var closing = client;
        var binding = client.BindAsync(Admin);
        var bindId = await server.ReceiveAsync<BindRequest>();
        var asking = client.WhoAmIAsync();
        if (isAnswered)
        {
            await server.SendAsync(bindId, new BindResponse(new LdapResult(ResultCode.InvalidCredentials)));
            await Assert.ThrowsAsync<LdapResultException>(() => Soon(binding));
            await server.SendAsync(await server.ReceiveAsync<ExtendedRequest>(), Me);
            Assert.Equal("u:me", await Soon(asking));
            return;
        }

        await client.DisposeAsync();
        await server.ReceiveAsync<UnbindRequest>();
        await Assert.ThrowsAsync<LdapConnectionClosedException>(() => Soon(asking));
        await Assert.ThrowsAsync<LdapConnectionClosedException>(() => Soon(binding));
    }

    /// <summary>
    /// A response that cannot be read fails its request, which the server is told to stop; the others go on.
    /// </summary>
    [Fact]
    public async Task AnUnreadableResponseFailsItsRequestOnly()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(Options);
        await using var closing = client;
        using var search = client.Search(Everything);
        var id = await server.ReceiveAsync<SearchRequest>();
        var asking = client.WhoAmIAsync();
        var asked = await server.ReceiveAsync<ExtendedRequest>();

        // Its name is not UTF-8.
        var unreadable = server.Encode(id, Entry with { ObjectName = "CN=~" });
        unreadable[Array.IndexOf(unreadable, (byte)'~')] = 0xFF;
        await server.SendAsync(id, Entry);
        await server.Stream.WriteAsync(unreadable);
        await server.SendAsync(asked, Me);
        Assert.Equal("u:me", await Soon(asking));
        Assert.NotNull(await Soon(search.ReadAsync().AsTask()));
        await Assert.ThrowsAsync<LdapFormatException>(() => Soon(search.ReadAsync().AsTask()));
        Assert.Equal(new AbandonRequest(id), (await server.ReceiveAsync()).ProtocolOp);

        // One for a request given up already.
        await server.Stream.WriteAsync(unreadable);
        asking = client.WhoAmIAsync();
        await server.SendAsync(await server.ReceiveAsync<ExtendedRequest>(), Me);
        Assert.Equal("u:me", await Soon(asking));
    }

    /// <summary>A search disposed before its end is not complete, whatever its pages so far.</summary>
    [Fact]
    public async Task SearchesGivenUpAreNotComplete()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(Options);
        await using var closing = client;
        var paged = client.SearchPaged(Everything, 1);
        var reading = paged.ReadAsync().AsTask();
        var id = await server.ReceiveAsync<SearchRequest>();
        await server.SendAsync(id, Entry);
        await server.SendAsync(
            id,
            new SearchResultDone(LdapResult.Success),
            Control.Create(new PagedResults(0, [1]), false));
        Assert.NotNull(await Soon(reading));
        reading = paged.ReadAsync().AsTask();
        await server.SendAsync(await server.ReceiveAsync<SearchRequest>(), Entry);
        Assert.NotNull(await Soon(reading));

        paged.Dispose();
        await Assert.ThrowsAsync<InvalidOperationException>(() => Soon(paged.ReadAsync().AsTask()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Soon(paged.ToResultsAsync()));

        var search = client.Search(Everything);
        search.Dispose();
        await Assert.ThrowsAsync<InvalidOperationException>(() => Soon(search.ReadAsync().AsTask()));
    }

    /// <summary>A caller that cancels learns so, at whichever step of the bind it was.</summary>
    [Fact]
    public async Task ConnectCancelledBetweenTwoSteps()
    {
        using var source = new CancellationTokenSource();
        var (stream, serverEnd) = Duplex.Create();
        var server = new ScriptedServer(serverEnd);
        var connecting = LdapClient.ConnectAsync(
            new ConnectedStream(stream),
            Options with
            {
                Authentication = Alice(options => new Interrupted(ScriptedSecurityContext.Client(options), source)),
            },
            source.Token);
        using var acceptor = Acceptor.Spnego(
            new ServerSecurityOptions { Accounts = [new NetworkCredential("alice", "password")] },
            ScriptedFactory.Instance);
        var message = await server.ReceiveAsync();
        var bind = Assert.IsType<BindRequest>(message.ProtocolOp);
        var step = await acceptor.StepAsync(((BindAuthentication.Sasl)bind.Authentication).Credentials!);
        await server.SendAsync(
            message.MessageId,
            new BindResponse(new LdapResult(ResultCode.SaslBindInProgress), step.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Soon(connecting));
    }

    /// <summary>
    /// The server answers a request, says why it leaves, and closes; the next request finds the connection closed before
    /// any of that is read.
    /// </summary>
    [Fact]
    public async Task WhatCameBeforeAFailedWrite()
    {
        var (inner, serverEnd) = Duplex.Create();
        var stream = new HeldStream(inner);
        await using var client = await LdapClient.ConnectAsync(new ConnectedStream(stream), Options);
        var server = new ScriptedServer(serverEnd);
        var first = client.WhoAmIAsync();
        await server.SendAsync(await server.ReceiveAsync<ExtendedRequest>(), Me);
        await server.SendAsync(0, Notice);
        serverEnd.Dispose();
        stream.IsBroken = true;
        var second = client.WhoAmIAsync();
        Assert.Equal("u:me", await Soon(first));
        var error = await Assert.ThrowsAsync<LdapConnectionClosedException>(() => Soon(second));
        Assert.Contains("shutting down", error.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// A client that leaves gives up on a server that takes nothing, not on one that takes a large request slowly.
    /// </summary>
    [Fact]
    public async Task UnbindBehindALargeRequest()
    {
        var (inner, serverEnd) = Duplex.Create();
        var client = await LdapClient.ConnectAsync(new ConnectedStream(new SlowStream(inner)), Options);
        var server = new ScriptedServer(serverEnd);
        var photo = new Change(
            ModifyOperation.Replace,
            new PartialAttribute("thumbnailPhoto", [new byte[1024 * 1024]]));
        var changing = client.ModifyAsync(new ModifyRequest("CN=a", [photo]));
        var closing = client.DisposeAsync();
        await server.ReceiveAsync<ModifyRequest>();
        await server.ReceiveAsync<UnbindRequest>();
        await closing;
        await Assert.ThrowsAsync<LdapConnectionClosedException>(() => Soon(changing));
    }

    /// <summary>One that never answers does not hold the follower that is disposed.</summary>
    [Fact]
    public async Task FollowerDisposedWhileItConnects()
    {
        var connector = new Silent();
        var follower = new ReferralFollower(Options with
        {
            Connector = connector,
            ConnectTimeout = TimeSpan.FromMinutes(5),
        });
        var connecting = follower.ConnectAsync(LdapUrl.Parse("ldap://other.example.com"));
        await Soon(connector.Called.Task);
        await Soon(follower.DisposeAsync().AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => Soon(connecting));
    }

    /// <summary>A context whose second step ends as the caller gives up.</summary>
    private sealed class Interrupted(ISecurityContext inner, CancellationTokenSource source) : ISecurityContext
    {
        private int _steps;

        public bool IsComplete => inner.IsComplete;

        public string PackageName => inner.PackageName;

        public string? ClientName => inner.ClientName;

        public bool? IsChannelBound => inner.IsChannelBound;

        public bool? IsSigningRequested => inner.IsSigningRequested;

        public bool? IsEncryptionRequested => inner.IsEncryptionRequested;

        public SecuritySizes Sizes => inner.Sizes;

        public async ValueTask<SecurityStep> StepAsync(
            ReadOnlyMemory<byte> token,
            CancellationToken cancellationToken = default)
        {
            var step = await inner.StepAsync(token, CancellationToken.None);
            if (++_steps == 2)
            {
                await source.CancelAsync();
            }

            return step;
        }

        public byte[] GetSessionKey() => inner.GetSessionKey();

        public byte[] Wrap(ReadOnlySpan<byte> data) => inner.Wrap(data);

        public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => inner.Unwrap(token, out encrypted);

        public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
            inner.Seal(signedPrefix, data, signedSuffix);

        public void Unseal(
            ReadOnlySpan<byte> signedPrefix,
            Span<byte> data,
            ReadOnlySpan<byte> signedSuffix,
            ReadOnlySpan<byte> token) => inner.Unseal(signedPrefix, data, signedSuffix, token);

        public byte[] Sign(ReadOnlySpan<byte> data) => inner.Sign(data);

        public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
            inner.VerifySignature(data, token);

        public void Dispose() => inner.Dispose();
    }

    /// <summary>A connection that gives nothing to read until a write failed.</summary>
    private sealed class HeldStream(Stream inner) : DelegatingStream(inner)
    {
        private readonly TaskCompletionSource _hasFailed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool IsBroken { get; set; }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            await _hasFailed.Task.WaitAsync(cancellationToken);
            return await base.ReadAsync(buffer, cancellationToken);
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (!IsBroken)
            {
                return base.WriteAsync(buffer, cancellationToken);
            }

            _ = Task.Delay(100, CancellationToken.None).ContinueWith(
                _ => _hasFailed.TrySetResult(),
                TaskScheduler.Default);
            throw new IOException("broken pipe");
        }
    }

    /// <summary>Takes about seven seconds for each megabyte.</summary>
    private sealed class SlowStream(Stream inner) : DelegatingStream(inner)
    {
        public override async ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            await Task.Delay(TimeSpan.FromSeconds(7) * ((double)buffer.Length / (1024 * 1024)), cancellationToken);
            await base.WriteAsync(buffer, cancellationToken);
        }
    }

    private sealed class Silent : IStreamConnector
    {
        public TaskCompletionSource Called { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host,
            int port,
            CancellationToken cancellationToken = default)
        {
            Called.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException();
        }
    }
}
