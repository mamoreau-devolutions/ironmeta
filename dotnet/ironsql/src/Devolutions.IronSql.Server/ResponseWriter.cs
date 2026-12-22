using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>Whether DONE tokens end the statements of a batch, or of a procedure.</summary>
public enum ResponseScope
{
    Batch,
    Procedure,
}

/// <summary>
/// Turns replies into a stream of tokens, with the flags of DONE tokens that clients rely on, and hands out whole
/// packets of it while the response goes on.
/// </summary>
/// <param name="columnEncryption">
/// Whether the client negotiated column encryption, so that result sets carry a key table.
/// </param>
public sealed class ResponseWriter(ResponseScope scope, bool columnEncryption = false)
{
    // SELECT, INSERT and EXECUTE. SqlClient leaves the count of a SELECT out of the rows a command affected.
    private const ushort SelectCommand = 0xC1;
    private const ushort InsertCommand = 0xC3;
    private const ushort ProcedureCommand = 0xE0;

    private readonly WireWriter _buffer = new();

    /// <summary>
    /// The DONE token of the last statement of a batch. It is written only once something follows it: until then,
    /// whether it ends the response is not known.
    /// </summary>
    private DoneToken? _lastDone;

    /// <summary>Whether an error came since the last DONE token.</summary>
    private bool _error;

    public ResponseScope Scope { get; set; } = scope;

    /// <summary>The bytes written and not taken yet.</summary>
    public int Length => _buffer.Length;

    /// <summary>Whether an error closes the connection after this response.</summary>
    public bool IsFatal { get; private set; }

    /// <summary>
    /// Writes a reply. <see cref="Reply.Delay"/> and <see cref="Reply.Close"/> are for the driver, and write nothing.
    /// </summary>
    public void Write(Reply reply)
    {
        switch (reply)
        {
            case Reply.Rows rows:
                WriteColumns(rows);
                var count = 0ul;
                foreach (var row in rows.Values)
                {
                    WriteRow(rows.Columns, row);
                    count++;
                }

                EndRows(count);
                break;
            case Reply.Count affected:
                EndStatement(DoneStatus.Count, affected.Value, InsertCommand);
                break;
            case Reply.Done:
                EndStatement(DoneStatus.Final, 0);
                break;
            case Reply.Error error:
                new MessageToken(error.Message, IsError: true).Encode(Next());
                _error = true;
                IsFatal |= error.Message.IsFatal;
                break;
            case Reply.Info info:
                new MessageToken(info.Message, IsError: false).Encode(Next());
                break;
            case Reply.ReturnStatus status:
                new ReturnStatusToken(status.Value).Encode(Next());
                break;
            case Reply.Output output:
                output.Value.Encode(Next());
                break;
            case Reply.EnvChange change:
                change.Value.Encode(Next());
                break;
            case Reply.Raw raw:
                Next().WriteBytes(raw.Tokens);
                break;
            case Reply.EndCall call:
                EndCall(call.IsLast);
                break;
        }
    }

    /// <summary>Starts a result set: then come its rows, and <see cref="EndRows"/>.</summary>
    public void WriteColumns(Reply.Rows rows)
    {
        if (rows.Keys.Count > 0 && !columnEncryption)
        {
            throw new InvalidOperationException("encrypted columns for a client without column encryption");
        }

        ColumnMetadata.EncodeAll(Next(), rows.Columns, columnEncryption ? rows.Keys : null);
    }

    public void WriteRow(IReadOnlyList<ColumnMetadata> columns, ReadOnlySpan<SqlValue> row)
    {
        var hasNull = false;
        foreach (var value in row)
        {
            hasNull |= value.IsNull;
        }

        RowToken.Encode(Next(), columns, row, nullBitmap: hasNull);
    }

    public void EndRows(ulong count) => EndStatement(DoneStatus.Count, count);

    /// <summary>Ends a call of an RPC request.</summary>
    public void EndCall(bool isLast)
    {
        var status = TakeError() | (isLast ? DoneStatus.Final : DoneStatus.More);
        new DoneToken(DoneKind.Procedure, status, ProcedureCommand).Encode(Next());
    }

    /// <summary>
    /// Writes a SESSIONSTATE token where [MS-TDS] 2.2.7.21 wants it, right before the last DONE token: call this before
    /// <see cref="EndBatch"/>, or before the last <see cref="EndCall"/>.
    /// </summary>
    public void WriteSessionState(SessionStateToken state)
    {
        if (_error)
        {
            Next(); // Another DONE token follows, for the error.
        }

        state.Encode(_buffer);
    }

    /// <summary>Ends a batch: with the DONE token of its last statement, or one more after anything else.</summary>
    public void EndBatch()
    {
        if (_lastDone is { } done && !_error)
        {
            (done with { Status = done.Status & ~DoneStatus.More }).Encode(_buffer);
            _lastDone = null;
            return;
        }

        new DoneToken(DoneKind.Statement, TakeError()).Encode(Next());
    }

    /// <summary>Ends the response where it is, to acknowledge an attention.</summary>
    public void AcknowledgeAttention() => new DoneToken(DoneKind.Statement, DoneStatus.Attention).Encode(Next());

    /// <summary>Answers a request the client abandoned ([MS-TDS] 2.2.1.6): with this, and nothing else.</summary>
    public void AnswerIgnored() => new DoneToken(DoneKind.Statement, DoneStatus.Error).Encode(Next());

    /// <summary>Takes the bytes that fill whole packets of <paramref name="payloadSize"/> bytes.</summary>
    public byte[] TakeWholePackets(int payloadSize)
    {
        var length = _buffer.Length / payloadSize * payloadSize;
        var taken = _buffer.WrittenSpan[..length].ToArray();
        var rest = _buffer.WrittenSpan[length..].ToArray();
        _buffer.Clear();
        _buffer.WriteBytes(rest);
        return taken;
    }

    /// <summary>Takes everything written.</summary>
    public byte[] Take()
    {
        var bytes = Next().ToArray();
        _buffer.Clear();
        return bytes;
    }

    private void EndStatement(DoneStatus status, ulong count, ushort command = SelectCommand)
    {
        status |= DoneStatus.More | TakeError();
        var writer = Next();
        if (Scope == ResponseScope.Batch)
        {
            _lastDone = new DoneToken(DoneKind.Statement, status, command, count);
        }
        else
        {
            new DoneToken(DoneKind.InProcedure, status, command, count).Encode(writer);
        }
    }

    private DoneStatus TakeError()
    {
        var status = _error ? DoneStatus.Error : DoneStatus.Final;
        _error = false;
        return status;
    }

    /// <summary>The buffer, for something that follows the last DONE token.</summary>
    private WireWriter Next()
    {
        _lastDone?.Encode(_buffer);
        _lastDone = null;
        return _buffer;
    }
}
