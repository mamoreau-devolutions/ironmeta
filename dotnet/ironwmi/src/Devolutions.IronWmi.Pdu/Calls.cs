using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Wmio;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary>The request of a call without parameters: <c>ORPCTHIS</c> only.</summary>
/// <remarks>
/// <c>IEnumWbemClassObject::Reset</c> and <c>Clone</c>, <c>IWbemFetchSmartEnum::GetSmartEnum</c>,
/// <c>IWbemBackupRestoreEx::Pause</c> and <c>Resume</c>.
/// </remarks>
public static class EmptyRequest
{
    public static byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, _ => { });
}

/// <summary>The response of a call that only returns an HRESULT.</summary>
public sealed record StatusResponse(WbemStatus Status)
{
    public byte[] Encode() => Orpc.EncodeResponse(e => e.WriteStatus(Status));

    public static StatusResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        return new(d.ReadStatus());
    }
}

/// <summary>
/// The response of a call that returns one interface pointer and an HRESULT, such as <c>NTLMLogin</c>, <c>ExecQuery</c> or
/// <c>GetSmartEnum</c>.
/// </summary>
/// <param name="Interface">The reference; null on failure. The caller owns its references.</param>
/// <param name="Status">The HRESULT.</param>
public sealed record InterfaceResponse(ObjRef? Interface, WbemStatus Status)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteReference(Interface);
        e.WriteStatus(Status);
    });

    public static InterfaceResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        return new(d.ReadReference(), d.ReadStatus());
    }
}

/// <summary><c>IWbemLevel1Login::NTLMLogin</c>, for every authentication package despite its name.</summary>
/// <param name="Namespace">The namespace, such as <c>//./root/cimv2</c>.</param>
/// <param name="Locale">The preferred locale, such as <c>MS_409</c>; null lets the server choose.</param>
public sealed record NtlmLoginRequest(string? Namespace, string? Locale = null)
{
    public int Flags { get; init; }

    public WbemContext? Context { get; init; }

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteValue(Unique(WideString), Namespace);
        e.WriteValue(Unique(WideString), Locale);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
    });

    public static NtlmLoginRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadValue(Unique(WideString)), d.ReadValue(Unique(WideString)))
        {
            Flags = d.ReadInt32(),
            Context = d.ReadContext(),
        };
    }
}

/// <summary>
/// <c>IWbemServices::ExecQuery</c> or <c>ExecNotificationQuery</c>. The response is an <see cref="InterfaceResponse"/> with
/// an <c>IEnumWbemClassObject</c>.
/// </summary>
/// <param name="Query">The WQL query.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record ExecQueryRequest(string Query, int Flags = 0, WbemContext? Context = null)
{
    public string Language { get; init; } = "WQL";

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Bstr.Write(e, Language);
        Bstr.Write(e, Query);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
    });

    public static ExecQueryRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var language = d.ReadText();
        return new(d.ReadText(), d.ReadInt32(), d.ReadContext()) { Language = language };
    }
}

/// <summary>
/// <c>IEnumWbemClassObject::Next</c>, or <c>Skip</c>, whose response is a <see cref="StatusResponse"/> with
/// <see cref="WbemStatus.False"/> when fewer objects remained.
/// </summary>
/// <param name="Timeout">How long to wait at most, in milliseconds, or <see cref="WbemTimeout.Infinite"/>.</param>
/// <param name="Count">The most objects to return or to pass over.</param>
public sealed record EnumNextRequest(int Timeout, uint Count)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteInt32(Timeout);
        e.WriteUInt32(Count);
    });

    public static EnumNextRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadInt32(), d.ReadUInt32());
    }
}

/// <summary>The response of <c>IEnumWbemClassObject::Next</c>.</summary>
/// <param name="Objects">The objects.</param>
/// <param name="Status">
/// <see cref="WbemStatus.False"/> when the enumeration ended with fewer objects than asked for,
/// <see cref="WbemStatus.TimedOut"/> when the time ran out first.
/// </param>
public sealed record EnumNextResponse(IReadOnlyList<EncodingUnit> Objects, WbemStatus Status)
{
    private static readonly NdrType<ConformantVaryingArray<MInterfacePointer?>> ObjectsNdr =
        ConformantVarying(Unique(MInterfacePointer.Ndr));

    /// <param name="count">How many objects the request asked for.</param>
    public byte[] Encode(uint count) => Orpc.EncodeResponse(e =>
    {
        MInterfacePointer?[] pointers = [.. Objects.Select(ClassObject.ToInterface)];
        e.WriteValue(ObjectsNdr, new ConformantVaryingArray<MInterfacePointer?>(pointers, count));
        e.WriteUInt32((uint)pointers.Length);
        e.WriteStatus(Status);
    });

    public static EnumNextResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        var pointers = d.ReadValue(ObjectsNdr).Items;
        var returned = d.ReadUInt32();
        var status = d.ReadStatus();
        if (returned != pointers.Length)
        {
            throw new WireFormatException(
                $"IEnumWbemClassObject::Next: {returned} objects announced, {pointers.Length} sent");
        }

        return new(ClassObjects(pointers), status);
    }

    internal static EncodingUnit[] ClassObjects(MInterfacePointer?[] pointers)
    {
        var page = DecodeBudget.ForPage(pointers.Sum(pointer => (long)(pointer?.Data.Length ?? 0)));
        return Array.ConvertAll(
            pointers,
            pointer => ClassObject.FromInterface(
                pointer ?? throw new WireFormatException("a null object among the results"), page));
    }
}
