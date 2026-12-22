using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>
/// The stubs of ORPC calls (MS-DCOM 3.2.4.2): an RPC request on the interface's IPID (the object UUID of the request) that
/// starts with <c>ORPCTHIS</c>, whose response starts with <c>ORPCTHAT</c>. Both are NDR20.
/// </summary>
public static class Orpc
{
    /// <summary>A request: <c>ORPCTHIS</c>, then the parameters that <paramref name="encode"/> writes.</summary>
    public static byte[] EncodeRequest(OrpcThis orpcThis, Action<NdrEncoder> encode)
    {
        ArgumentNullException.ThrowIfNull(encode);
        var encoder = new NdrEncoder(NdrSyntax.Ndr20);
        encoder.WriteValue(OrpcThis.Ndr, orpcThis);
        encode(encoder);
        return encoder.ToArray();
    }

    /// <summary>Reads the <c>ORPCTHIS</c> of a request; the decoder is then on the parameters.</summary>
    public static OrpcThis DecodeRequest(ReadOnlyMemory<byte> stub, out NdrDecoder decoder)
    {
        decoder = new NdrDecoder(NdrSyntax.Ndr20, stub);
        return decoder.ReadValue(OrpcThis.Ndr);
    }

    /// <summary>A response: an empty <c>ORPCTHAT</c>, then the results that <paramref name="encode"/> writes.</summary>
    public static byte[] EncodeResponse(Action<NdrEncoder> encode)
    {
        ArgumentNullException.ThrowIfNull(encode);
        var encoder = new NdrEncoder(NdrSyntax.Ndr20);
        encoder.WriteValue(OrpcThat.Ndr, new OrpcThat());
        encode(encoder);
        return encoder.ToArray();
    }

    /// <summary>Reads the <c>ORPCTHAT</c> of a response; the decoder is then on the results.</summary>
    public static OrpcThat DecodeResponse(ReadOnlyMemory<byte> stub, out NdrDecoder decoder)
    {
        decoder = new NdrDecoder(NdrSyntax.Ndr20, stub);
        return decoder.ReadValue(OrpcThat.Ndr);
    }
}
