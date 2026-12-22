using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Wmio;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary>
/// Custom-marshaled <c>IWbemClassObject</c> references: an <c>OBJREF_CUSTOM</c> whose data is an EncodingUnit ([MS-WMI]
/// 2.2.4).
/// </summary>
public static class ClassObject
{
    /// <exception cref="EncodeException">The object is inconsistent.</exception>
    public static MInterfacePointer ToInterface(EncodingUnit value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(new ObjRef.Custom(
            WmiId.IidWbemClassObject, WmiId.ClsidWbemClassObjectUnmarshaler, value.Encode()));
    }

    public static EncodingUnit FromInterface(MInterfacePointer pointer) => FromInterface(pointer, null);

    /// <param name="pointer">The reference.</param>
    /// <param name="page">What all the objects of the message may decode to.</param>
    internal static EncodingUnit FromInterface(MInterfacePointer pointer, DecodeBudget? page)
    {
        ArgumentNullException.ThrowIfNull(pointer);
        if (pointer.ToObjRef() is not ObjRef.Custom custom)
        {
            throw new WireFormatException("the IWbemClassObject is not custom-marshaled");
        }

        var src = new WireReader(custom.Data);
        return EncodingUnit.Decode(ref src, page);
    }

    /// <summary>The class of an instance, or the name of a class.</summary>
    internal static string? ClassName(EncodingUnit unit) =>
        unit.Object.AsInstance()?.ClassName ?? unit.Object.AsClass()?.Name;
}

/// <summary>The parameters that many calls share.</summary>
internal static class Parameters
{
    private static readonly NdrType<MInterfacePointer?> InterfaceNdr = Unique(MInterfacePointer.Ndr);

    public static void WriteInt32(this NdrEncoder encoder, int value) => encoder.WriteUInt32((uint)value);

    public static int ReadInt32(this NdrDecoder decoder) => (int)decoder.ReadUInt32();

    public static void WriteStatus(this NdrEncoder encoder, WbemStatus status) => encoder.WriteUInt32(status.Value);

    public static WbemStatus ReadStatus(this NdrDecoder decoder) => new(decoder.ReadUInt32());

    /// <summary>A string that a null pointer leaves empty.</summary>
    public static string ReadText(this NdrDecoder decoder) => Bstr.Read(decoder) ?? "";

    public static void WriteInterface(this NdrEncoder encoder, MInterfacePointer? pointer) =>
        encoder.WriteValue(InterfaceNdr, pointer);

    public static MInterfacePointer? ReadInterface(this NdrDecoder decoder) => decoder.ReadValue(InterfaceNdr);

    public static void WriteReference(this NdrEncoder encoder, ObjRef? reference) =>
        encoder.WriteInterface(reference is null ? null : new MInterfacePointer(reference));

    public static ObjRef? ReadReference(this NdrDecoder decoder) => decoder.ReadInterface()?.ToObjRef();

    public static void WriteObject(this NdrEncoder encoder, EncodingUnit? value) =>
        encoder.WriteInterface(value is null ? null : ClassObject.ToInterface(value));

    public static EncodingUnit? ReadObject(this NdrDecoder decoder) =>
        decoder.ReadInterface() is { } pointer ? ClassObject.FromInterface(pointer) : null;

    public static void WriteContext(this NdrEncoder encoder, WbemContext? context) =>
        encoder.WriteInterface(context?.ToInterface());

    public static WbemContext? ReadContext(this NdrDecoder decoder) =>
        decoder.ReadInterface() is { } pointer ? WbemContext.FromInterface(pointer) : null;

    /// <summary>
    /// An <c>[in, out, unique] T**</c>: null when the client does not ask for the interface, otherwise a pointer to the
    /// interface pointer, null in a request.
    /// </summary>
    public static void WriteInOut(this NdrEncoder encoder, bool isWanted, MInterfacePointer? pointer = null)
    {
        encoder.WritePointer(isWanted);
        if (isWanted)
        {
            encoder.WriteInterface(pointer);
        }
    }

    /// <summary>Whether the client asks for the interface.</summary>
    public static bool ReadInOut(this NdrDecoder decoder, out MInterfacePointer? pointer)
    {
        var isWanted = decoder.ReadPointer() != 0;
        pointer = isWanted ? decoder.ReadInterface() : null;
        return isWanted;
    }

    /// <summary>
    /// The object of a response, unless the call failed: a failed call can leave garbage behind.
    /// </summary>
    public static EncodingUnit? ObjectOf(MInterfacePointer? pointer, WbemStatus status) =>
        pointer is null || status.IsError ? null : ClassObject.FromInterface(pointer);
}
