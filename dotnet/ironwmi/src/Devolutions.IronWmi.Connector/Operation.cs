using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi.Connector;

/// <summary>One call on a WMI interface: its request, and how to read its response.</summary>
/// <typeparam name="T">What the response gives.</typeparam>
public sealed class WmiOperation<T>
{
    private readonly Func<OrpcThis, byte[]> _encode;
    private readonly Func<ReadOnlyMemory<byte>, T> _decode;

    internal WmiOperation(
        string name, ushort opnum, Func<OrpcThis, byte[]> encode, Func<ReadOnlyMemory<byte>, T> decode)
    {
        Name = name;
        Opnum = opnum;
        _encode = encode;
        _decode = decode;
    }

    /// <summary>The operation, such as <c>IWbemServices::ExecQuery</c>.</summary>
    public string Name { get; }

    public ushort Opnum { get; }

    /// <summary>The request stub.</summary>
    public byte[] Encode(OrpcThis orpcThis) => _encode(orpcThis);

    /// <summary>Reads the response stub.</summary>
    /// <exception cref="WmiException">The server failed the operation.</exception>
    /// <exception cref="WireFormatException">The response is malformed, or lacks what it must hold.</exception>
    public T Decode(ReadOnlyMemory<byte> stub) => _decode(stub);

    public override string ToString() => Name;
}

/// <summary>How the responses that several operations share are read.</summary>
internal static class Operations
{
    /// <summary>An operation that returns an interface. The caller owns the references.</summary>
    public static WmiOperation<ObjRef> Interface(string name, ushort opnum, Func<OrpcThis, byte[]> encode) =>
        new(name, opnum, encode, stub =>
        {
            var response = InterfaceResponse.Decode(stub);
            WmiException.ThrowIfFailed(name, response.Status);
            return Required(name, response.Interface);
        });

    /// <summary>An operation that returns its status only, which is a success.</summary>
    public static WmiOperation<WbemStatus> Status(string name, ushort opnum, Func<OrpcThis, byte[]> encode) =>
        new(name, opnum, encode, stub =>
        {
            var status = StatusResponse.Decode(stub).Status;
            WmiException.ThrowIfFailed(name, status);
            return status;
        });

    public static T Required<T>(string name, T? value)
        where T : class =>
        value ?? throw new WireFormatException($"{name} succeeded without a result");
}
