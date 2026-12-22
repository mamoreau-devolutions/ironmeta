using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.Connector;

/// <summary>Some results of an enumeration.</summary>
/// <param name="Objects">The objects.</param>
/// <param name="IsLast">Whether the enumeration has no more.</param>
/// <param name="IsTimedOut">Whether the time ran out before the server had as many objects as asked for.</param>
public sealed record Page(IReadOnlyList<EncodingUnit> Objects, bool IsLast, bool IsTimedOut = false)
{
    /// <summary>The instances; the classes, which a schema query returns, are left out.</summary>
    public IEnumerable<InstanceType> Instances => Objects.Select(unit => unit.Object.AsInstance()).OfType<InstanceType>();

    /// <summary>
    /// <c>WBEM_S_FALSE</c>, fewer objects than asked for, is the end; after <c>WBEM_S_TIMEDOUT</c> there can be more.
    /// </summary>
    internal static Page New(IReadOnlyList<EncodingUnit> objects, WbemStatus status) =>
        status == WbemStatus.TimedOut ? new Page(objects, false, true)
        : status == WbemStatus.NoError ? new Page(objects, objects.Count == 0)
        : new Page(objects, true);
}

/// <summary>Reads an enumeration a page at a time, until <see cref="IsDone"/>.</summary>
public abstract class Enumeration
{
    private protected Enumeration()
    {
    }

    /// <summary>Whether the last page was read.</summary>
    public bool IsDone { get; private set; }

    /// <summary>Reads the next page.</summary>
    /// <param name="timeout">
    /// How long the server waits for <paramref name="count"/> objects at most, in milliseconds, or
    /// <see cref="WbemTimeout.Infinite"/>.
    /// </param>
    /// <param name="count">The most objects in the page, at least 1.</param>
    /// <exception cref="InvalidOperationException">The last page was read.</exception>
    public WmiOperation<Page> Next(int timeout, uint count)
    {
        ArgumentOutOfRangeException.ThrowIfZero(count);
        return IsDone ? throw new InvalidOperationException("the enumeration is over") : NextPage(timeout, count);
    }

    /// <summary>Pages again from the start, after <see cref="EnumeratorOperation.Reset"/>.</summary>
    public void Restart() => IsDone = false;

    private protected abstract WmiOperation<Page> NextPage(int timeout, uint count);

    private protected Page Take(Page page)
    {
        IsDone = page.IsLast;
        return page;
    }
}

/// <summary>Reads an <c>IEnumWbemClassObject</c>.</summary>
public sealed class QueryEnumeration : Enumeration
{
    private const string Name = "IEnumWbemClassObject::Next";

    private protected override WmiOperation<Page> NextPage(int timeout, uint count) => new(
        Name,
        EnumOpnum.Next,
        new EnumNextRequest(timeout, count).Encode,
        stub =>
        {
            var response = EnumNextResponse.Decode(stub);
            WmiException.ThrowIfFailed(Name, response.Status);
            return Take(Page.New(response.Objects, response.Status));
        });
}

/// <summary>
/// Reads the network-optimized enumerator ([MS-WMI] 3.2.4.1.1), which sends each class once: query <c>IWbemFetchSmartEnum</c>
/// on the <c>IEnumWbemClassObject</c>, get an <c>IWbemWCOSmartEnum</c> with <see cref="GetSmartEnum"/>, and read from it.
/// </summary>
public sealed class SmartEnumeration : Enumeration
{
    private const string Name = "IWbemWCOSmartEnum::Next";

    private readonly Guid _proxyId;
    private readonly ObjectArrayDecoder _decoder = new();

    public SmartEnumeration()
        : this(Guid.NewGuid())
    {
    }

    /// <param name="proxyId">Identifies the client to the server.</param>
    public SmartEnumeration(Guid proxyId) => _proxyId = proxyId;

    /// <summary><c>IWbemFetchSmartEnum::GetSmartEnum</c>. The caller owns the references.</summary>
    public static WmiOperation<ObjRef> GetSmartEnum() => Operations.Interface(
        "IWbemFetchSmartEnum::GetSmartEnum", SmartEnumOpnum.GetSmartEnum, EmptyRequest.Encode);

    private protected override WmiOperation<Page> NextPage(int timeout, uint count) => new(
        Name,
        SmartEnumOpnum.Next,
        new SmartNextRequest(_proxyId, timeout, count).Encode,
        stub =>
        {
            var response = SmartNextResponse.Decode(stub);
            WmiException.ThrowIfFailed(Name, response.Status);
            var objects = response.Buffer is { Length: > 0 } buffer ? _decoder.Decode(buffer) : [];
            return objects.Count == response.Returned
                ? Take(Page.New(objects, response.Status))
                : throw new WireFormatException($"{Name}: {response.Returned} objects announced, {objects.Count} sent");
        });
}

/// <summary>
/// The other operations of an <c>IEnumWbemClassObject</c> ([MS-WMI] 3.1.4.4). A forward-only one refuses <see cref="Reset"/>
/// and <see cref="Clone"/>.
/// </summary>
public static class EnumeratorOperation
{
    /// <summary>Goes back to the start.</summary>
    public static WmiOperation<WbemStatus> Reset() =>
        Operations.Status("IEnumWbemClassObject::Reset", EnumOpnum.Reset, EmptyRequest.Encode);

    /// <summary>
    /// Passes over <paramref name="count"/> objects, waiting at most <paramref name="timeout"/> milliseconds. The status is
    /// <see cref="WbemStatus.False"/> when fewer remained, <see cref="WbemStatus.TimedOut"/> when the time ran out first.
    /// </summary>
    public static WmiOperation<WbemStatus> Skip(int timeout, uint count) =>
        Operations.Status("IEnumWbemClassObject::Skip", EnumOpnum.Skip, new EnumNextRequest(timeout, count).Encode);

    /// <summary>Another enumerator at the same position. The caller owns its references.</summary>
    public static WmiOperation<ObjRef> Clone() =>
        Operations.Interface("IEnumWbemClassObject::Clone", EnumOpnum.Clone, EmptyRequest.Encode);
}
