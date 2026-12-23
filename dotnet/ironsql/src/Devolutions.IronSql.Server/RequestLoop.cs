using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>Answers the requests of a session one after the other, until the client leaves.</summary>
internal sealed class RequestLoop
{
    /// <summary>A response is sent as it grows beyond this.</summary>
    private const int StreamThreshold = 64 * 1024;

    /// <summary>The messages read ahead of the one being answered. An attention must be, to cancel it.</summary>
    private const int ReadAhead = 4;

    private readonly SqlHandler _handler;
    private readonly ServerSession _session;
    private readonly IPacketStream _stream;
    private readonly PacketWriter _writer;
    private readonly int _maxMessageLength;
    private readonly Channel<IncomingMessage> _incoming = Channel.CreateBounded<IncomingMessage>(
        new BoundedChannelOptions(ReadAhead) { SingleReader = true, SingleWriter = true });
    private Task<bool>? _next;

    public RequestLoop(
        SqlHandler handler,
        ServerSession session,
        IPacketStream stream,
        PacketWriter writer,
        int maxMessageLength)
    {
        _handler = handler;
        _session = session;
        _stream = stream;
        _writer = writer;
        _maxMessageLength = maxMessageLength;
    }

    private enum Interruption
    {
        None,

        /// <summary>The client asks to cancel the request.</summary>
        Attention,

        /// <summary>The client left.</summary>
        Left,
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var reading = ReadAsync(stop.Token);
        try
        {
            while (await WaitForNextAsync(cancellationToken).ConfigureAwait(false))
            {
                if (_incoming.Reader.TryRead(out var message) &&
                    !await HandleAsync(message, cancellationToken).ConfigureAwait(false))
                {
                    break;
                }
            }

            await _stream.CloseAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
            await reading.ConfigureAwait(false);
        }
    }

    private static bool IsInsertBulk(string sql)
    {
        var words = sql.AsSpan().TrimStart();
        return NextIs(ref words, "INSERT") && NextIs(ref words, "BULK");

        static bool NextIs(ref ReadOnlySpan<char> text, string word)
        {
            var end = text.IndexOfAny(" \t\r\n\f\v");
            var next = end < 0 ? text : text[..end];
            var matches = next.Equals(word, StringComparison.OrdinalIgnoreCase);
            text = text[next.Length..].TrimStart();
            return matches;
        }
    }

    private static string? StringOf(IReadOnlyList<RpcParam> parameters, int index) =>
        index < parameters.Count &&
        parameters[index].Value is ParamValue.Scalar { Value: { Kind: SqlValueKind.String } value }
            ? value.AsString()
            : null;

    private static int? IntOf(IReadOnlyList<RpcParam> parameters, int index) =>
        index < parameters.Count &&
        parameters[index].Value is ParamValue.Scalar { Value: { Kind: SqlValueKind.Int } value }
            ? value.AsInt()
            : null;

    private static string NameOf(ProcId id) => id switch
    {
        ProcId.SpCursor => "sp_cursor",
        ProcId.SpCursorOpen => "sp_cursoropen",
        ProcId.SpCursorPrepare => "sp_cursorprepare",
        ProcId.SpCursorExecute => "sp_cursorexecute",
        ProcId.SpCursorPrepExec => "sp_cursorprepexec",
        ProcId.SpCursorUnprepare => "sp_cursorunprepare",
        ProcId.SpCursorFetch => "sp_cursorfetch",
        ProcId.SpCursorOption => "sp_cursoroption",
        ProcId.SpCursorClose => "sp_cursorclose",
        ProcId.SpExecuteSql => "sp_executesql",
        ProcId.SpPrepare => "sp_prepare",
        ProcId.SpExecute => "sp_execute",
        ProcId.SpPrepExec => "sp_prepexec",
        ProcId.SpPrepExecRpc => "sp_prepexecrpc",
        ProcId.SpUnprepare => "sp_unprepare",
        _ => id.ToString(),
    };

    private static Reply WrongArguments(ProcId id) => new Reply.Error(
        8144,
        $"Procedure or function {NameOf(id)} has too many or too few arguments specified.");

    private static Reply UnknownHandle(int handle) =>
        new Reply.Error(8179, $"Could not find prepared statement with handle {handle}.");

    private async Task ReadAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (await Framing.ReadMessageAsync(_stream, _maxMessageLength, null, cancellationToken)
                .ConfigureAwait(false) is { } message)
            {
                await _incoming.Writer.WriteAsync(message, cancellationToken).ConfigureAwait(false);
            }

            _incoming.Writer.TryComplete();
        }
        catch (Exception exception)
        {
            // For the one who waits for a message, after those that came before.
            _incoming.Writer.TryComplete(exception);
        }
    }

    /// <summary>Whether another message comes. One wait at a time is enough, whoever gave up on it.</summary>
    private Task<bool> WaitForNextAsync(CancellationToken cancellationToken)
    {
        if (_next is null || _next.IsCompleted)
        {
            _next = _incoming.Reader.WaitToReadAsync(cancellationToken).AsTask();
        }

        return _next;
    }

    /// <summary>Whether an attention came, without waiting for one.</summary>
    private bool TakeAttention() =>
        _incoming.Reader.TryPeek(out var message) &&
        message.Type == PacketType.Attention &&
        _incoming.Reader.TryRead(out _);

    /// <summary>Waits for <paramref name="work"/>, or for the client to interrupt it.</summary>
    private async ValueTask<Interruption> WaitAsync(Task work, CancellationToken cancellationToken)
    {
        var next = WaitForNextAsync(cancellationToken);
        await Task.WhenAny(work, next).ConfigureAwait(false);
        if (work.IsCompleted)
        {
            return Interruption.None;
        }

        if (!await next.ConfigureAwait(false))
        {
            return Interruption.Left;
        }

        if (TakeAttention())
        {
            return Interruption.Attention;
        }

        _incoming.Reader.TryPeek(out var message);
        throw new SqlProtocolException($"a {message?.Type} message while a request runs");
    }

    private ValueTask SendAsync(byte[] tokens, bool isLast, CancellationToken cancellationToken) =>
        _writer.WriteAsync(PacketType.TabularResult, tokens, isLast, cancellationToken);

    /// <summary>Answers a message; false ends the connection.</summary>
    private async ValueTask<bool> HandleAsync(IncomingMessage message, CancellationToken cancellationToken)
    {
        // An INSERT BULK that ran is followed by its data, whatever else the client meant to send.
        var expectsBulkLoad = _session.ExpectsBulkLoad;
        _session.ExpectsBulkLoad = false;

        var response = new ResponseWriter(ResponseScope.Batch, _session.LoginInfo.ColumnEncryption);
        if (message.IsIgnored)
        {
            response.AnswerIgnored();
            await SendAsync(response.Take(), isLast: true, cancellationToken).ConfigureAwait(false);
            return true;
        }

        ServerRequest request;
        try
        {
            request = ServerRequest.Decode(message.Type, message.Payload, _session.LoginInfo.ColumnEncryption);
        }
        catch (WireFormatException)
        {
            await SendErrorAsync(
                4002,
                "The incoming tabular data stream (TDS) protocol stream is incorrect.").ConfigureAwait(false);
            return false;
        }

        if (request is ServerRequest.Attention)
        {
            // The response it cancels is already complete.
            response.AcknowledgeAttention();
            await SendAsync(response.Take(), isLast: true, cancellationToken).ConfigureAwait(false);
            return true;
        }

        if (expectsBulkLoad && request is not ServerRequest.BulkLoad)
        {
            await SendErrorAsync(
                4022,
                "Bulk load data was expected but not sent. The batch will be terminated.").ConfigureAwait(false);
            return true;
        }

        var keepsTransaction = (message.Status & PacketStatus.ResetConnectionSkipTran) != 0;
        if (keepsTransaction || (message.Status & PacketStatus.ResetConnection) != 0)
        {
            _session.Reset(keepsTransaction);
            response.Write(new Reply.EnvChange(new EnvChangeToken.ResetConnectionAck()));
        }

        _session.QueryNotification = request.Headers?.QueryNotification;
        if (request.Headers is { } headers && headers.TransactionDescriptor != _session.CurrentTransaction)
        {
            await SendErrorAsync(
                3989,
                "New request is not allowed to start because it should come with valid transaction descriptor.")
                .ConfigureAwait(false);
            return true;
        }

        return await RespondAsync(request, response, cancellationToken).ConfigureAwait(false);

        ValueTask SendErrorAsync(int number, string text)
        {
            response.Write(new Reply.Error(number, text));
            response.EndBatch();
            return SendAsync(response.Take(), isLast: true, cancellationToken);
        }
    }

    private async ValueTask<bool> RespondAsync(
        ServerRequest request,
        ResponseWriter response,
        CancellationToken cancellationToken)
    {
        response.Scope = request is ServerRequest.Rpc ? ResponseScope.Procedure : ResponseScope.Batch;
        var failed = false;
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var replies = DispatchAsync(request, cancel.Token).GetAsyncEnumerator(cancel.Token);
        await using (replies.ConfigureAwait(false))
        {
            while (true)
            {
                var interruption = TakeAttention() ? Interruption.Attention : Interruption.None;
                if (interruption == Interruption.None)
                {
                    var next = replies.MoveNextAsync();
                    if (next.IsCompleted)
                    {
                        if (!await next.ConfigureAwait(false))
                        {
                            break;
                        }
                    }
                    else
                    {
                        var work = next.AsTask();
                        try
                        {
                            interruption = await WaitAsync(work, cancellationToken).ConfigureAwait(false);
                        }
                        finally
                        {
                            if (!work.IsCompleted)
                            {
                                // The iterator cannot be disposed of, nor the session used, while it runs.
                                await cancel.CancelAsync().ConfigureAwait(false);
                                await ((Task)work).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                            }
                        }

                        if (interruption == Interruption.None && !await work.ConfigureAwait(false))
                        {
                            break;
                        }
                    }
                }

                if (interruption == Interruption.None)
                {
                    switch (replies.Current)
                    {
                        case Reply.Close:
                            await SendAsync(response.Take(), isLast: false, cancellationToken).ConfigureAwait(false);
                            return false;
                        case Reply.Delay delay:
                            await SendAsync(response.Take(), isLast: false, cancellationToken).ConfigureAwait(false);
                            interruption = await WaitAsync(Task.Delay(delay.Duration, cancel.Token), cancellationToken)
                                .ConfigureAwait(false);
                            break;
                        case Reply.Rows rows:
                            interruption = await SendRowsAsync(rows, response, cancellationToken).ConfigureAwait(false);
                            break;
                        case var reply:
                            if (reply is Reply.EndCall { IsLast: true })
                            {
                                WriteStateUpdate(response);
                            }
                            else if (reply is Reply.EnvChange change)
                            {
                                _session.Apply(change.Value);
                            }

                            failed |= reply is Reply.Error;
                            response.Write(reply);
                            await SendWholePacketsAsync(response, cancellationToken).ConfigureAwait(false);
                            break;
                    }
                }

                switch (interruption)
                {
                    case Interruption.Attention:
                        await cancel.CancelAsync().ConfigureAwait(false);
                        response.AcknowledgeAttention();
                        await SendAsync(response.Take(), isLast: true, cancellationToken).ConfigureAwait(false);
                        return true;
                    case Interruption.Left:
                        await cancel.CancelAsync().ConfigureAwait(false);
                        return false;
                }
            }
        }

        if (response.Scope == ResponseScope.Batch)
        {
            WriteStateUpdate(response);
            response.EndBatch();
        }

        _session.ExpectsBulkLoad = !failed && request is ServerRequest.Batch batch && IsInsertBulk(batch.Value.Sql);
        await SendAsync(response.Take(), isLast: true, cancellationToken).ConfigureAwait(false);
        return !response.IsFatal;
    }

    private void WriteStateUpdate(ResponseWriter response)
    {
        if (_session.TakeStateUpdate() is { } update)
        {
            response.WriteSessionState(update);
        }
    }

    private async ValueTask<Interruption> SendRowsAsync(
        Reply.Rows rows,
        ResponseWriter response,
        CancellationToken cancellationToken)
    {
        response.WriteColumns(rows);
        var count = 0ul;
        foreach (var row in rows.Values)
        {
            response.WriteRow(rows.Columns, row);
            count++;
            if (await SendWholePacketsAsync(response, cancellationToken).ConfigureAwait(false) && TakeAttention())
            {
                return Interruption.Attention;
            }
        }

        response.EndRows(count);
        return Interruption.None;
    }

    /// <summary>Sends what fills packets, if there is a lot; returns whether there was.</summary>
    private async ValueTask<bool> SendWholePacketsAsync(ResponseWriter response, CancellationToken cancellationToken)
    {
        if (response.Length <= StreamThreshold)
        {
            return false;
        }

        await SendAsync(response.TakeWholePackets(_writer.PayloadSize), isLast: false, cancellationToken)
            .ConfigureAwait(false);
        return true;
    }

    private async IAsyncEnumerable<Reply> DispatchAsync(
        ServerRequest request,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        switch (request)
        {
            case ServerRequest.Batch batch:
                var query = new Query(batch.Value.Sql, [], QuerySource.Batch);
                await foreach (var reply in _handler.QueryAsync(_session, query, cancellationToken)
                    .ConfigureAwait(false))
                {
                    yield return reply;
                }

                break;
            case ServerRequest.BulkLoad load:
                await foreach (var reply in _handler.BulkLoadAsync(_session, load, cancellationToken)
                    .ConfigureAwait(false))
                {
                    yield return reply;
                }

                break;
            case ServerRequest.TransactionManager transaction:
                foreach (var reply in RunTransactionRequest(transaction.Value.Request))
                {
                    yield return reply;
                }

                break;
            case ServerRequest.Rpc rpc:
                for (var i = 0; i < rpc.Value.Calls.Count; i++)
                {
                    await foreach (var reply in CallAsync(rpc.Value.Calls[i], cancellationToken).ConfigureAwait(false))
                    {
                        yield return reply;
                    }

                    yield return new Reply.EndCall(i + 1 == rpc.Value.Calls.Count);
                }

                break;
        }
    }

    /// <summary>
    /// Runs a call. The system procedures for queries with parameters and for prepared statements are the server's.
    /// </summary>
    private async IAsyncEnumerable<Reply> CallAsync(
        RpcCall call,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var parameters = call.Parameters;
        Query? query = null;
        Reply? last = null;
        switch (call.Id)
        {
            case ProcId.SpExecuteSql:
                if (StringOf(parameters, 0) is not { } text)
                {
                    yield return WrongArguments(ProcId.SpExecuteSql);
                    yield break;
                }

                query = new Query(text, parameters.Skip(2).ToArray(), QuerySource.ExecuteSql);
                break;
            case ProcId.SpPrepExec or ProcId.SpPrepare:
                if (StringOf(parameters, 1) is not { } declarations || StringOf(parameters, 2) is not { } sql)
                {
                    yield return WrongArguments(call.Id.Value);
                    yield break;
                }

                var prepared = _session.Prepare(sql, declarations);
                last = new Reply.Output(new ReturnValueToken(
                    parameters[0].Name,
                    ValueEncoder.InferType(prepared),
                    prepared));
                if (call.Id == ProcId.SpPrepExec)
                {
                    query = new Query(sql, parameters.Skip(3).ToArray(), QuerySource.Prepared, prepared);
                }

                break;
            case ProcId.SpExecute or ProcId.SpUnprepare:
                if (IntOf(parameters, 0) is not { } handle)
                {
                    yield return WrongArguments(call.Id.Value);
                    yield break;
                }

                if (!_session.Prepared.TryGetValue(handle, out var statement))
                {
                    yield return UnknownHandle(handle);
                    yield break;
                }

                if (call.Id == ProcId.SpExecute)
                {
                    query = new Query(statement.Sql, parameters.Skip(1).ToArray(), QuerySource.Prepared, handle);
                }
                else
                {
                    _session.Unprepare(handle);
                }

                break;
            default:
                // A system procedure called by its number has the parameters it takes the default of marked so.
                var procedure = call.Id is { } id
                    ? new ProcedureCall(
                        NameOf(id),
                        parameters
                            .Select(parameter => parameter with
                            {
                                Status = parameter.Status & ~ParamStatus.Default,
                            })
                            .ToArray())
                    : new ProcedureCall(call.Name ?? "", parameters);
                await foreach (var reply in _handler.CallAsync(_session, procedure, cancellationToken)
                    .ConfigureAwait(false))
                {
                    yield return reply;
                }

                yield break;
        }

        if (query is not null)
        {
            await foreach (var reply in _handler.QueryAsync(_session, query, cancellationToken).ConfigureAwait(false))
            {
                yield return reply;
            }
        }

        if (last is not null)
        {
            yield return last;
        }
    }

    private IEnumerable<Reply> RunTransactionRequest(TmRequest request)
    {
        var current = _session.CurrentTransaction;
        switch (request)
        {
            case TmRequest.Begin when current != 0:
                return [new Reply.Error(3998, "A transaction is already active.")];
            case TmRequest.Begin:
                return [_session.BeginTransaction(), new Reply.Done()];
            case TmRequest.Commit or TmRequest.Rollback when current == 0:
                return
                [
                    new Reply.Error(
                        3902,
                        "The COMMIT or ROLLBACK TRANSACTION request has no corresponding BEGIN TRANSACTION."),
                ];
            case TmRequest.Commit commit:
                return End(EnvChangeToken.TransactionKind.Commit, commit.BeginAfter);
            case TmRequest.Rollback { Name.Length: > 0 }:
                // Back to a savepoint: the transaction goes on.
                return [new Reply.Done()];
            case TmRequest.Rollback rollback:
                return End(EnvChangeToken.TransactionKind.Rollback, rollback.BeginAfter);
            case TmRequest.Save when current == 0:
                return
                [
                    new Reply.Error(628, "The SAVE TRANSACTION request has no corresponding BEGIN TRANSACTION."),
                ];
            case TmRequest.Save:
                return [new Reply.Done()];
            default:
                return [new Reply.Error(8509, "Distributed transactions are not supported.")];
        }

        IEnumerable<Reply> End(EnvChangeToken.TransactionKind kind, BeginAfter? beginAfter)
        {
            // Following this reply ends the transaction, and the next one is begun only then.
            yield return new Reply.EnvChange(new EnvChangeToken.Transaction(kind, current));
            if (beginAfter is not null)
            {
                yield return _session.BeginTransaction();
            }

            yield return new Reply.Done();
        }
    }
}
