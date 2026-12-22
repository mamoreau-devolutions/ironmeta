using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.Server;

/// <summary>What an enumerator reads. The members may be called concurrently.</summary>
internal abstract class ResultSource
{
    private readonly object _lock = new();

    /// <summary>
    /// Takes the next objects. The status is <see cref="WbemStatus.NoError"/> when there were as many as asked for.
    /// </summary>
    public (IReadOnlyList<EncodingUnit> Objects, WbemStatus Status) Take(uint count)
    {
        lock (_lock)
        {
            var objects = Next((int)Math.Min(count, int.MaxValue));
            return (objects, objects.Count == count ? WbemStatus.NoError : Short);
        }
    }

    /// <summary>Goes back to the first object.</summary>
    /// <returns>Whether it can.</returns>
    public bool TryReset()
    {
        lock (_lock)
        {
            return Rewind();
        }
    }

    /// <summary>The same objects, from the same position on; null when they can be read once only.</summary>
    public ResultSource? TryClone()
    {
        lock (_lock)
        {
            return Copy();
        }
    }

    /// <summary>The status when fewer objects come than asked for.</summary>
    protected abstract WbemStatus Short { get; }

    protected abstract IReadOnlyList<EncodingUnit> Next(int count);

    protected virtual bool Rewind() => false;

    protected virtual ResultSource? Copy() => null;
}

/// <summary>The results of a query or of an enumeration.</summary>
internal sealed class ObjectSource(EncodingUnit[] objects, int position = 0) : ResultSource
{
    private int _position = position;

    protected override WbemStatus Short => WbemStatus.False;

    protected override IReadOnlyList<EncodingUnit> Next(int count)
    {
        var taken = new ArraySegment<EncodingUnit>(objects, _position, Math.Min(count, objects.Length - _position));
        _position += taken.Count;
        return taken;
    }

    protected override bool Rewind()
    {
        _position = 0;
        return true;
    }

    protected override ResultSource Copy() => new ObjectSource(objects, _position);
}

/// <summary>The events of a namespace that a query selects.</summary>
internal sealed class EventSource(Repository repository, string ns, WqlQuery query, long cursor) : ResultSource
{
    private long _cursor = cursor;

    protected override WbemStatus Short => WbemStatus.TimedOut;

    protected override IReadOnlyList<EncodingUnit> Next(int count)
    {
        var events = repository.TakeEvents(ns, query, ref _cursor, count);
        var objects = new WmiObjects(repository, ns);
        return events.ConvertAll(e => new EncodingUnit(ObjectBlock.Instance(
            objects.Instance(query.Project(e) with { ClassName = e.ClassName }))));
    }
}

/// <summary><c>IEnumWbemClassObject</c> and <c>IWbemFetchSmartEnum</c>.</summary>
internal sealed class EnumeratorObject(DcomContext context, ResultSource source, bool isForwardOnly) : WmiDcomObject
{
    protected override ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken) => new(Respond(iid, opnum, stub));

    private byte[] Respond(Guid iid, ushort opnum, ReadOnlyMemory<byte> stub)
    {
        if (iid == WmiId.IidWbemFetchSmartEnum)
        {
            return opnum == SmartEnumOpnum.GetSmartEnum
                ? new InterfaceResponse(
                    context.Export(new SmartEnumObject(source), WmiId.IidWbemWcoSmartEnum), WbemStatus.NoError).Encode()
                : throw OutOfRange(opnum);
        }

        switch (opnum)
        {
            case EnumOpnum.Reset:
                return Status(!isForwardOnly && source.TryReset() ? WbemStatus.NoError : WbemStatus.InvalidOperation);

            case EnumOpnum.Next:
                var next = EnumNextRequest.Decode(stub, out _);
                var (objects, status) = source.Take(next.Count);
                return new EnumNextResponse(objects, status).Encode(next.Count);

            case EnumOpnum.NextAsync:
                return Status(NextAsyncRequest.Decode(stub, out _).Count == 0 ? WbemStatus.False : WbemStatus.NotSupported);

            case EnumOpnum.Clone:
                return (!isForwardOnly && source.TryClone() is { } copy
                    ? new InterfaceResponse(context.ExportEnumerator(copy, isForwardOnly: false), WbemStatus.NoError)
                    : new InterfaceResponse(null, WbemStatus.InvalidOperation)).Encode();

            case EnumOpnum.Skip:
                return Status(source.Take(EnumNextRequest.Decode(stub, out _).Count).Status);

            default:
                throw OutOfRange(opnum);
        }
    }
}

/// <summary>
/// <c>IWbemWCOSmartEnum</c>: the results of its enumerator as ObjectArrays, with each class once.
/// </summary>
internal sealed class SmartEnumObject(ResultSource source) : WmiDcomObject
{
    private readonly ObjectArrayEncoder _encoder = new();

    protected override ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        if (opnum != SmartEnumOpnum.Next)
        {
            throw OutOfRange(opnum);
        }

        var request = SmartNextRequest.Decode(stub, out _);

        // One lock for both: a page may leave out the classes of an earlier one.
        lock (_encoder)
        {
            var (objects, status) = source.Take(request.Count);
            var buffer = objects.Count == 0 ? null : _encoder.Encode(objects);
            return new(new SmartNextResponse((uint)objects.Count, buffer, status).Encode());
        }
    }
}

/// <summary>How an operation ended.</summary>
internal abstract record Outcome(WbemStatus Status)
{
    public sealed record Failed(WbemStatus Error) : Outcome(Error);

    /// <summary>An object, or the output parameters of a method if it has some.</summary>
    public sealed record Object(EncodingUnit? Value) : Outcome(WbemStatus.NoError);

    /// <summary>A namespace was opened.</summary>
    public sealed record Services(string Namespace) : Outcome(WbemStatus.NoError);

    /// <summary>The instance at this path was written.</summary>
    public sealed record Path(string Value) : Outcome(WbemStatus.NoError);

    public sealed record Done() : Outcome(WbemStatus.NoError);
}

/// <summary><c>IWbemCallResult</c>, of an operation that is over.</summary>
internal sealed class CallResultObject(DcomContext context, Outcome outcome) : WmiDcomObject
{
    protected override ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken) => new(Respond(opnum, stub));

    private byte[] Respond(ushort opnum, ReadOnlyMemory<byte> stub)
    {
        // The timeout does not matter.
        _ = CallResultRequest.Decode(stub, out _);
        switch (opnum)
        {
            case CallResultOpnum.GetResultObject:
                return (outcome is Outcome.Object { Value: { } value }
                    ? new ResultObjectResponse(value, WbemStatus.NoError)
                    : new ResultObjectResponse(null, FailureOr(WbemStatus.NotFound))).Encode();

            case CallResultOpnum.GetResultString:
                return (outcome is Outcome.Path { Value: { Length: > 0 } path }
                    ? new ResultStringResponse(path, WbemStatus.NoError)
                    : new ResultStringResponse("", FailureOr(WbemStatus.InvalidOperation))).Encode();

            case CallResultOpnum.GetResultServices:
                return (outcome is Outcome.Services { Namespace: var ns }
                    ? new InterfaceResponse(context.ExportServices(ns), WbemStatus.NoError)
                    : new InterfaceResponse(null, FailureOr(WbemStatus.InvalidOperation))).Encode();

            case CallResultOpnum.GetCallStatus:
                return new CallStatusResponse(outcome.Status, WbemStatus.NoError).Encode();

            default:
                throw OutOfRange(opnum);
        }
    }

    /// <summary>The status of the operation when it failed, else that of asking for a result it does not have.</summary>
    private WbemStatus FailureOr(WbemStatus missing) => outcome is Outcome.Failed ? outcome.Status : missing;
}
