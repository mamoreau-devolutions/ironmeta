using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Wmio;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary><c>IWbemWCOSmartEnum::Next</c> ([MS-WMI] 3.1.4.7).</summary>
/// <param name="ProxyId">Identifies the client: the server remembers which classes it sent to it.</param>
/// <param name="Timeout">How long to wait at most, in milliseconds, or <see cref="WbemTimeout.Infinite"/>.</param>
/// <param name="Count">The most objects to return.</param>
public sealed record SmartNextRequest(Guid ProxyId, int Timeout, uint Count)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        // A REFGUID is a reference pointer: the GUID itself.
        e.WriteValue(Uuid, ProxyId);
        e.WriteInt32(Timeout);
        e.WriteUInt32(Count);
    });

    public static SmartNextRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadValue(Uuid), d.ReadInt32(), d.ReadUInt32());
    }
}

/// <summary>The response of <c>IWbemWCOSmartEnum::Next</c>.</summary>
/// <param name="Returned">How many objects it holds.</param>
/// <param name="Buffer">
/// The ObjectArray, for an <see cref="ObjectArrayDecoder"/>; null or empty when no object is returned.
/// </param>
/// <param name="Status">See <see cref="EnumNextResponse.Status"/>.</param>
public sealed record SmartNextResponse(uint Returned, byte[]? Buffer, WbemStatus Status)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteUInt32(Returned);
        e.WriteUInt32((uint)(Buffer?.Length ?? 0));
        e.WriteValue(Unique(ConformantBytes), Buffer);
        e.WriteStatus(Status);
    });

    public static SmartNextResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        var returned = d.ReadUInt32();
        var size = d.ReadUInt32();
        var buffer = d.ReadValue(Unique(ConformantBytes));
        var status = d.ReadStatus();
        if (buffer is not null && buffer.Length != size)
        {
            throw new WireFormatException(
                $"IWbemWCOSmartEnum::Next: {size} bytes announced, {buffer.Length} sent");
        }

        return new(returned, buffer, status);
    }
}

/// <summary>The constants of an ObjectArray ([MS-WMI] 2.2.14).</summary>
internal static class ObjectArray
{
    public const byte Class = 1;
    public const byte Instance = 2;
    public const byte InstanceWithoutClass = 3;

    public static ReadOnlySpan<byte> Signature => "WBEMDATA"u8;
}

/// <summary>
/// Decodes ObjectArrays ([MS-WMI] 2.2.14). It keeps the classes of the instances it received: an instance sent without its
/// class refers to that of an earlier one, possibly of an earlier call. Use one per enumeration.
/// </summary>
public sealed class ObjectArrayDecoder
{
    private readonly Dictionary<Guid, ClassPart> _classes = [];

    /// <summary>Decodes one ObjectArray; an instance sent without its class is given a copy of it.</summary>
    public IReadOnlyList<EncodingUnit> Decode(ReadOnlySpan<byte> buffer)
    {
        var src = new WireReader(buffer);
        var byteOrdering = src.ReadUInt32LittleEndian();
        if (byteOrdering != 0)
        {
            throw new WireFormatException($"ObjectArray: unsupported byte ordering {byteOrdering}");
        }

        if (!src.ReadBytes(8).SequenceEqual(ObjectArray.Signature))
        {
            throw new WireFormatException("ObjectArray: the signature is not WBEMDATA");
        }

        var header = src.ReadUInt32LittleEndian();
        _ = src.ReadUInt32LittleEndian();
        if (header < 20)
        {
            throw new WireFormatException($"ObjectArray: a header of {header} bytes is too small");
        }

        // The flags, version and packet type, then whatever a longer header holds.
        Skip(ref src, header, 20);
        header = src.ReadUInt32LittleEndian();
        _ = src.ReadUInt32LittleEndian();
        Skip(ref src, header, 8);
        header = src.ReadUInt32LittleEndian();
        _ = src.ReadUInt32LittleEndian();
        var count = src.ReadUInt32LittleEndian();
        Skip(ref src, header, 12);

        var objects = new List<EncodingUnit>();
        long classCopies = 0;
        var page = DecodeBudget.ForPage(buffer.Length);
        for (; count > 0; count--)
        {
            header = src.ReadUInt32LittleEndian();
            var size = src.ReadUInt32LittleEndian();
            var kind = src.ReadByte();
            Skip(ref src, header, 9);
            objects.Add(DecodeObject(kind, new WireReader(Split(ref src, size)), ref classCopies, page));
        }

        return objects;
    }

    private static ReadOnlySpan<byte> Split(ref WireReader src, uint size) => size <= (uint)src.Remaining
        ? src.ReadBytes((int)size)
        : throw new WireFormatException($"ObjectArray: {size} bytes announced, {src.Remaining} left");

    /// <summary>Passes over what a header of <paramref name="size"/> bytes holds past the known ones.</summary>
    private static void Skip(ref WireReader src, uint size, uint known)
    {
        if (size > known)
        {
            Split(ref src, size - known);
        }
    }

    /// <param name="kind">The type of the object.</param>
    /// <param name="src">Its packet.</param>
    /// <param name="classCopies">What the classes given to instances sent without theirs decoded to.</param>
    /// <param name="page">What all the objects of the array may decode to.</param>
    private EncodingUnit DecodeObject(byte kind, WireReader src, ref long classCopies, DecodeBudget page)
    {
        var header = src.ReadUInt32LittleEndian();
        var size = src.ReadUInt32LittleEndian();
        var classId = kind == ObjectArray.Class ? default : src.ReadGuid();
        Skip(ref src, header, kind == ObjectArray.Class ? 8u : 24u);
        var data = new WireReader(Split(ref src, size));
        switch (kind)
        {
            case ObjectArray.Class:
                return ObjectBlock.Decode(ref data, page);

            case ObjectArray.Instance:
                var block = ObjectBlock.Decode(ref data, page);
                if (block.AsInstance() is { } instance)
                {
                    _classes[classId] = instance.Class.Clone();
                }

                return block;

            case ObjectArray.InstanceWithoutClass:
                if (!_classes.TryGetValue(classId, out var classPart))
                {
                    throw new WireFormatException("ObjectArray: an instance without class of an unknown class");
                }

                // Each instance gets a copy of its class: one large class and many small instances would otherwise decode to an
                // unbounded amount. Ordinary classes decode to at most four times their length; more counts as a longer one.
                if (classPart.Encoded is { } encoded)
                {
                    classCopies += Math.Max(encoded.Bytes.Length, encoded.DecodedLength / 4);
                }

                if (classCopies > Budget.MaxDecodedBytes)
                {
                    throw new WireFormatException(
                        $"ObjectArray: instances whose classes add up to more than {Budget.MaxDecodedBytes} bytes");
                }

                var bare = InstanceNoClass.Decode(ref data, classPart, page);
                return new ObjectBlock(
                    bare.Flags,
                    bare.Decoration,
                    new InstanceType { Class = classPart.Clone(), Instance = bare.Instance });

            default:
                throw new WireFormatException($"ObjectArray: unknown object type {kind}");
        }
    }
}

/// <summary>
/// Encodes ObjectArrays, for an <see cref="ObjectArrayDecoder"/>: the first instance of each class is sent whole, the later
/// ones without their class. Use one per enumeration and client.
/// </summary>
public sealed class ObjectArrayEncoder
{
    private readonly List<(ClassPart Class, Guid Id)> _classes = [];

    /// <summary>One ObjectArray with <paramref name="objects"/>, in order.</summary>
    /// <exception cref="EncodeException">An object is inconsistent.</exception>
    public byte[] Encode(IEnumerable<EncodingUnit> objects)
    {
        ArgumentNullException.ThrowIfNull(objects);
        var body = new WireWriter();
        uint count = 0;
        foreach (var unit in objects)
        {
            var (kind, classId, data) = EncodeObject(unit.Object);
            var header = classId is null ? 8 : 24;
            body.WriteUInt32LittleEndian(9);
            body.WriteUInt32LittleEndian((uint)(header + data.Length));
            body.WriteByte(kind);
            body.WriteUInt32LittleEndian((uint)header);
            body.WriteUInt32LittleEndian((uint)data.Length);
            if (classId is { } id)
            {
                body.WriteGuid(id);
            }

            body.WriteBytes(data);
            count++;
        }

        var dst = new WireWriter();
        dst.WriteUInt32LittleEndian(0);
        dst.WriteBytes(ObjectArray.Signature);
        dst.WriteUInt32LittleEndian(26);
        dst.WriteUInt32LittleEndian((uint)body.Length + 20);

        // No flags, version 1, packet type 1: an ObjectArray.
        dst.WriteBytes([0, 0, 0, 0, 1, 1]);
        dst.WriteUInt32LittleEndian(8);
        dst.WriteUInt32LittleEndian((uint)body.Length + 12);
        dst.WriteUInt32LittleEndian(12);
        dst.WriteUInt32LittleEndian((uint)body.Length);
        dst.WriteUInt32LittleEndian(count);
        dst.WriteBytes(body.WrittenSpan);
        return dst.ToArray();
    }

    private (byte Kind, Guid? ClassId, byte[] Data) EncodeObject(ObjectBlock block)
    {
        if (block.AsInstance() is not { } instance)
        {
            return (ObjectArray.Class, null, block.Encode());
        }

        foreach (var (classPart, known) in _classes)
        {
            if (classPart.Equals(instance.Class))
            {
                var data = new WireWriter();
                new InstanceNoClass { Flags = block.Flags, Decoration = block.Decoration, Instance = instance.Instance }
                    .Encode(instance.Class, data);
                return (ObjectArray.InstanceWithoutClass, known, data.ToArray());
            }
        }

        var bytes = new WireWriter();
        bytes.WriteUInt64LittleEndian((ulong)_classes.Count + 1);
        bytes.WriteBytes("IRONWMI\0"u8);
        var id = new Guid(bytes.WrittenSpan);
        _classes.Add((instance.Class.Clone(), id));
        return (ObjectArray.Instance, id, block.Encode());
    }
}
