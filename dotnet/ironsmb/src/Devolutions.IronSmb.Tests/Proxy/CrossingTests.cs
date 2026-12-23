using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Tests.Client;
using Devolutions.IronSmb.Tests.Server;
using static Devolutions.IronSmb.Tests.Proxy.TerminateProtocolTests;

namespace Devolutions.IronSmb.Tests.Proxy;

/// <summary>
/// The terminating proxy when what the client sends crosses what the server answers, in an order that the test
/// imposes.
/// </summary>
public class CrossingTests
{
    /// <summary>
    /// The server answered when the client cancels: a file that the client was told is not open must not stay open on
    /// the server, nor a share connected, nor a range locked.
    /// </summary>
    [Fact]
    public async Task WhatACancelledCallMadeIsUndone()
    {
        var upstream = new CrossingSession();
        await using var fixture = ProxyFixture.Terminate(
            new SmbPolicy { AllowAnyShare = true }, wrap: session => upstream.Over(session));
        using var client = await ConnectAsync(fixture);
        var tree = await ConnectTreeAsync(client);

        await CancelAsync(client, tree, upstream, PolicyTests.Open(@"docs\real.txt"));
        var close = Assert.IsType<CloseRequest>(await upstream.NextAsync(Command.Close));
        Assert.Equal(Assert.IsType<CreateResponse>(upstream.Answer!.Body).FileId, close.FileId);

        await CancelAsync(client, 0, upstream, new TreeConnectRequest { Path = @"\\localhost\other" });
        await upstream.NextAsync(Command.TreeDisconnect);

        await client.SendEncryptedAsync(On(client, tree, PolicyTests.Open(@"docs\real.txt")));
        var opened = Assert.IsType<CreateResponse>((await FinalsAsync(client, 1))[0].Body);
        var range = new LockElement
        {
            Offset = 1,
            Length = 2,
            Flags = LockFlags.ExclusiveLock | LockFlags.FailImmediately,
        };
        await CancelAsync(client, tree, upstream, new LockRequest { FileId = opened.FileId, Locks = [range] });
        var unlock = Assert.IsType<LockRequest>(await upstream.NextAsync(Command.Lock));
        Assert.Equal([range with { Flags = LockFlags.Unlock }], unlock.Locks);

        client.Dispose();
        await fixture.FinishAsync();
    }

    /// <summary>
    /// The server may give the id of a share or of a file that it just closed to the next one, whose answer may
    /// overtake that of the closing.
    /// </summary>
    [Fact]
    public async Task ALateAnswerToAClosingLeavesWhatTookItsId()
    {
        var upstream = new CrossingSession { ReusesIds = true };
        await using var fixture = ProxyFixture.Terminate(
            new SmbPolicy { AllowAnyShare = true }, wrap: session => upstream.Over(session));
        using var client = await ConnectAsync(fixture);
        var tree = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(On(client, tree, PolicyTests.Open(@"docs\real.txt")));
        var opened = Assert.IsType<CreateResponse>((await FinalsAsync(client, 1))[0].Body);

        upstream.Hold(Command.Close);
        await client.SendEncryptedAsync(On(client, tree, new CloseRequest { FileId = opened.FileId }));
        await upstream.Answered;
        await client.SendEncryptedAsync(On(client, tree, PolicyTests.Open(@"docs\real.txt")));
        Assert.Equal(
            opened.FileId, Assert.IsType<CreateResponse>((await FinalsAsync(client, 1))[0].Body).FileId);
        upstream.Release();
        Assert.IsType<CloseResponse>((await FinalsAsync(client, 1))[0].Body);
        await client.SendEncryptedAsync(On(client, tree, Read(opened.FileId, 0)));
        Assert.Equal(NtStatus.Success, (await FinalsAsync(client, 1))[0].Header.Status);

        upstream.Hold(Command.TreeDisconnect);
        await client.SendEncryptedAsync(On(client, tree, new TreeDisconnectRequest()));
        await upstream.Answered;
        Assert.Equal(tree, await ConnectTreeAsync(client));
        upstream.Release();
        Assert.IsType<TreeDisconnectResponse>((await FinalsAsync(client, 1))[0].Body);
        await client.SendEncryptedAsync(On(client, tree, PolicyTests.Open(@"docs\real.txt")));
        Assert.Equal(NtStatus.Success, (await FinalsAsync(client, 1))[0].Header.Status);

        client.Dispose();
        await fixture.FinishAsync();
    }

    /// <summary>Sends a call, and cancels it once the server did it.</summary>
    private static async Task CancelAsync(RawClient client, uint tree, CrossingSession upstream, RequestBody body)
    {
        upstream.Hold(body.Command);
        var request = On(client, tree, body);
        await client.SendEncryptedAsync(request);
        await upstream.Answered;
        var cancel = new Header(Command.Cancel)
        {
            SessionId = client.SessionId,
            MessageId = request.Header.MessageId,
        };
        await client.SendEncryptedAsync((cancel, new CancelRequest()));
        Assert.Equal(NtStatus.Cancelled, (await FinalsAsync(client, 1))[0].Header.Status);
        upstream.Release();
    }

    /// <summary>
    /// The session to the server, whose answer to one request the test holds after the server did it.
    /// </summary>
    private sealed class CrossingSession : IRequestSession
    {
        private readonly System.Threading.Channels.Channel<RequestBody> _seen =
            System.Threading.Channels.Channel.CreateUnbounded<RequestBody>();

        private readonly object _gate = new();
        private IRequestSession? _session;
        private Command? _held;
        private TaskCompletionSource _answered = New();
        private TaskCompletionSource _released = New();
        private FileId? _file;
        private uint? _tree;

        /// <summary>The ids that the server gave the last ones.</summary>
        private (FileId File, uint Tree) _last;

        /// <summary>Gives every file, and every share, the id of the first one.</summary>
        public bool ReusesIds { get; init; }

        public uint MaxIOSize => _session!.MaxIOSize;

        /// <summary>The held answer.</summary>
        public RawResponse? Answer { get; private set; }

        /// <summary>Completed once the server answered the request to hold.</summary>
        public Task Answered => _answered.Task.WaitAsync(TestServer.Patience);

        public CrossingSession Over(IRequestSession session)
        {
            _session = session;
            return this;
        }

        public void Hold(Command command)
        {
            while (_seen.Reader.TryRead(out _))
            {
            }

            lock (_gate)
            {
                (_answered, _released, _held) = (New(), New(), command);
            }
        }

        public void Release() => _released.SetResult();

        /// <summary>The next request of a kind after the held one.</summary>
        public async Task<RequestBody> NextAsync(Command command)
        {
            while (true)
            {
                var body = await _seen.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
                if (body.Command == command)
                {
                    return body;
                }
            }
        }

        public async Task<RawResponse> RequestRawAsync(
            RequestBody body, uint treeId, bool encrypt, HeaderFlags flags, CancellationToken cancellationToken)
        {
            TaskCompletionSource? answered = null;
            var released = Task.CompletedTask;
            lock (_gate)
            {
                if (_held == body.Command)
                {
                    (answered, released, _held) = (_answered, _released.Task, null);
                }
            }

            if (answered is null)
            {
                _seen.Writer.TryWrite(body);
            }

            if (ReusesIds)
            {
                treeId = treeId == 0 ? 0 : _last.Tree;
                body = body switch
                {
                    ReadRequest read => read with { FileId = _last.File },
                    CloseRequest close => close with { FileId = _last.File },
                    _ => body,
                };
            }

            var response = await _session!.RequestRawAsync(body, treeId, encrypt, flags, CancellationToken.None);
            if (ReusesIds)
            {
                response = Reuse(response);
            }

            if (answered is not null)
            {
                Answer = response;
                answered.SetResult();
                await released;
            }

            return response;
        }

        private RawResponse Reuse(RawResponse response)
        {
            switch (response.Body)
            {
                case CreateResponse created:
                    _last.File = created.FileId;
                    _file ??= created.FileId;
                    return response with { Body = created with { FileId = _file.Value } };
                case TreeConnectResponse:
                    _last.Tree = response.Header.TreeId;
                    _tree ??= response.Header.TreeId;
                    return response with { Header = response.Header with { TreeId = _tree.Value } };
                default:
                    return response;
            }
        }

        private static TaskCompletionSource New() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
