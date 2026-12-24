using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Tests.Dcom;

public class MessageTests
{
    private const ulong Oxid = 0x1122_3344_5566_7788;

    private static readonly Guid Clsid = new("8bc3f05e-d86b-11d0-a075-00c04fb68820");
    private static readonly Guid Iid = new("f309ad18-d86a-11d0-a075-00c04fb68820");
    private static readonly Guid Ipid = new("00001c02-0a88-ffff-1122-334455667788");
    private static readonly Guid Cid = new("00000001-0002-0003-0404-040404040404");

    private static OrpcThis This => new() { CausalityId = Cid };

    private static StdObjRef Reference =>
        new() { PublicReferences = 5, Oxid = Oxid, Oid = 0x99AA_BBCC_DDEE_FF00, Ipid = Ipid };

    private static DualStringArray Bindings => new()
    {
        StringBindings = [new(TowerId.Tcp, "SERVER[49667]"), new(TowerId.Tcp, "192.0.2.10[49667]")],
        SecurityBindings = [new(0x0A, ""), new(0x10, "host/server.example.com")],
    };

    [Fact]
    public void DualStringArrays()
    {
        // The smallest one (MS-DCOM 2.2.19.1): four zeros, security bindings at 2.
        Assert.Equal(new ushort[4], new DualStringArray().ToUnits(out var offset));
        Assert.Equal(2, offset);
        AssertEqual(new DualStringArray(), DualStringArray.FromUnits(new ushort[4], 2));

        // "SERVER[49667]": tower ID, 13 characters, NUL; then the second binding and the terminator.
        var units = Bindings.ToUnits(out offset);
        Assert.Equal((TowerId.Tcp, 0), (units[0], units[14]));
        Assert.Equal(15 + 19 + 1, offset);
        AssertEqual(Bindings, DualStringArray.FromUnits(units, offset));
        Assert.ThrowsAny<WireFormatException>(() => DualStringArray.FromUnits(units.AsSpan(0, 20), offset));
        Assert.ThrowsAny<WireFormatException>(() => DualStringArray.FromUnits([7, 65], 2));
        Assert.ThrowsAny<WireFormatException>(() => DualStringArray.FromUnits([0, 0, 10], 2));

        var binding = Bindings.TcpBinding!;
        Assert.Equal(("SERVER", "49667", (ushort?)49667), (binding.Host, binding.Endpoint, binding.TcpPort));
        Assert.Null(new StringBinding(TowerId.Tcp, "SERVER").TcpPort);
        Assert.Null(new StringBinding(TowerId.NamedPipe, @"SERVER[\pipe\x]").TcpPort);
        AssertEqual(
            Bindings,
            DualStringArray.Ndr.Decode(NdrSyntax.Ndr20, DualStringArray.Ndr.Encode(NdrSyntax.Ndr20, Bindings)));
    }

    /// <summary>The count of the entries is that of the array, which 16 bits hold (MS-DCOM 2.2.19.2).</summary>
    [Fact]
    public void DualStringArrayCounts()
    {
        // No string binding, then a security binding whose principal name is as long as the array lets it.
        foreach (var (count, length) in new[] { (4, 70_000), (3, 4), (5, 4) })
        {
            var units = new ushort[length];
            if (length > 4)
            {
                units.AsSpan(2, length - 4).Fill('a');
            }

            var bytes = new byte[8 + (2 * length)];
            BinaryPrimitives.WriteInt32LittleEndian(bytes, length);
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(4), (ushort)count);
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(6), 2);
            Buffer.BlockCopy(units, 0, bytes, 8, 2 * length);
            Assert.Throws<WireFormatException>(() => DualStringArray.Ndr.Decode(NdrSyntax.Ndr20, bytes));
        }
    }

    [Fact]
    public void ObjRefFormats()
    {
        var bytes = new ObjRef.Standard(Iid, Reference, Bindings).Encode();
        Assert.Equal("MEOW\x01\0\0\0"u8.ToArray(), bytes[..8]);
        Assert.Equal(Iid.ToByteArray(), bytes[8..24]);
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(24)));
        Assert.Equal(5u, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(28)));
        Assert.Equal(Oxid, BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(32)));
        Assert.Equal(Ipid.ToByteArray(), bytes[48..64]);
        var standard = Assert.IsType<ObjRef.Standard>(ObjRef.Decode(bytes));
        Assert.Equal((Iid, Reference), (standard.Iid, standard.Reference));
        AssertEqual(Bindings, standard.ResolverAddress);
        Assert.Equal(Reference, ((ObjRef)standard).Reference);
        Assert.Equal(bytes, standard.Encode());

        var handler = Assert.IsType<ObjRef.Handler>(
            ObjRef.Decode(new ObjRef.Handler(Iid, Reference, Clsid, new()).Encode()));
        Assert.Equal((Reference, Clsid), (handler.Reference, handler.Clsid));

        var customBytes = new ObjRef.Custom(Iid, Clsid, [1, 2, 3]).Encode();
        Assert.Equal((4, 3), (customBytes[4], customBytes[44]));
        var custom = Assert.IsType<ObjRef.Custom>(ObjRef.Decode(customBytes));
        Assert.Equal([1, 2, 3], custom.Data);
        Assert.Null(custom.Reference);

        var extendedBytes = new ObjRef.Extended(
            Iid, Reference, Bindings, [new DataElement(Cid, [.. Enumerable.Repeat((byte)9, 13)])]).Encode();
        var extended = Assert.IsType<ObjRef.Extended>(ObjRef.Decode(extendedBytes));
        Assert.Equal(13, Assert.Single(extended.Elements).Data.Length);
        Assert.Equal(extendedBytes, extended.Encode());

        foreach (var (index, value) in new (int, byte)[] { (0, (byte)'X'), (4, 0x10) })
        {
            var bad = bytes.ToArray();
            bad[index] = value;
            Assert.ThrowsAny<WireFormatException>(() => ObjRef.Decode(bad));
        }
    }

    /// <summary>However it is cut or changed, a reference decodes or fails cleanly.</summary>
    [Fact]
    public void HostileObjRefs()
    {
        ObjRef[] references =
        [
            new ObjRef.Extended(Iid, Reference, Bindings, [new DataElement(Cid, new byte[13])]),
            new ActivationRequest(Clsid, Iid).ToObjRef(),
            Activated().ToObjRef(),
        ];
        var random = new Random(1);
        foreach (var reference in references)
        {
            var bytes = reference.Encode();
            for (var i = 0; i < 5000; i++)
            {
                var hostile = i < bytes.Length ? bytes[..i] : bytes.ToArray();
                for (var j = random.Next(4); j > 0 && hostile.Length > 0; j--)
                {
                    hostile[random.Next(hostile.Length)] = (byte)random.Next(256);
                }

                Try(() => ActivationRequest.FromObjRef(ObjRef.Decode(hostile)));
                Try(() => ActivationResult.FromObjRef(ObjRef.Decode(hostile)));
            }
        }

        static void Try(Action action)
        {
            try
            {
                action();
            }
            catch (WireFormatException)
            {
                // The only exception allowed.
            }
        }
    }

    [Fact]
    public void OrpcThisInNdr20()
    {
        var bytes = OrpcThis.Ndr.Encode(NdrSyntax.Ndr20, This);
        Assert.Equal([5, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, .. Cid.ToByteArray(), 0, 0, 0, 0], bytes);
        var decoded = OrpcThis.Ndr.Decode(NdrSyntax.Ndr20, bytes);
        Assert.Equal((new ComVersion(5, 7), Cid), (decoded.Version, decoded.CausalityId));
        Assert.Null(decoded.Extensions);
    }

    [Fact]
    public void OrpcExtensions()
    {
        var payload = Enumerable.Repeat((byte)0xAB, 13).ToArray();
        var extensions = new OrpcExtentArray(new OrpcExtent(DcomId.ClsidErrorExtension, payload));

        // Rounded up to an even number of entries.
        Assert.Equal(2, extensions.Entries!.Length);
        var encoder = new NdrEncoder(NdrSyntax.Ndr20);
        encoder.WriteValue(OrpcThat.Ndr, new OrpcThat { Extensions = extensions });
        encoder.WriteValue(U32, HResult.NoInterface);
        var that = Orpc.DecodeResponse(encoder.ToArray(), out var results);
        var extent = Assert.Single(that.Extensions!.Extents);
        Assert.Equal((DcomId.ClsidErrorExtension, 16), (extent.Id, extent.Data.Length));
        Assert.Equal(payload, extent.Payload.ToArray());
        Assert.Equal(HResult.NoInterface, results.ReadValue(U32));
    }

    [Fact]
    public void SerializedTypes()
    {
        var bytes = TypeSerialization.Serialize(ComVersion.Ndr, new(5, 7));
        Assert.Equal(
            [1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC, 8, 0, 0, 0, 0, 0, 0, 0, 5, 0, 7, 0, 0, 0, 0, 0], bytes);
        Assert.Equal(new(5, 7), TypeSerialization.Deserialize(ComVersion.Ndr, bytes, out var consumed));
        Assert.Equal(bytes.Length, consumed);
        Assert.ThrowsAny<WireFormatException>(
            () => TypeSerialization.Deserialize(ComVersion.Ndr, bytes.AsMemory(0, 20), out _));
        bytes[1] = 0;
        Assert.ThrowsAny<WireFormatException>(() => TypeSerialization.Deserialize(ComVersion.Ndr, bytes, out _));
    }

    /// <summary>The last of two classes won: a filter could see another one than the server.</summary>
    [Fact]
    public void AnActivationNamesOneClass()
    {
        var first = ActivationProperties.Decode(new ActivationRequest(Clsid, Iid).ToObjRef().Data);
        var second = ActivationProperties.Decode(new ActivationRequest(Iid, Iid).ToObjRef().Data);
        var blob = ActivationProperties.Encode([.. first.Append(second[0]).Select(p => (p.Clsid, p.Data.ToArray()))]);
        Assert.ThrowsAny<WireFormatException>(() => ActivationRequest.FromObjRef(new ObjRef.Custom(Iid, Clsid, blob)));
    }

    [Fact]
    public void ActivationPropertiesIn()
    {
        var request = new ActivationRequest(Clsid, Iid);
        var blob = request.ToObjRef().Data;
        var properties = ActivationProperties.Decode(blob);
        Assert.Equal(
            [
                DcomId.ClsidInstantiationInfo, DcomId.ClsidActivationContextInfo, DcomId.ClsidServerLocationInfo,
                DcomId.ClsidScmRequestInfo,
            ],
            properties.Select(p => p.Clsid));

        // dwSize covers the header and the properties.
        var header = TypeSerialization.Deserialize(CustomHeader.Ndr, blob.AsMemory(8), out var headerLength);
        Assert.Equal(((uint)blob.Length - 8, (uint)headerLength), (header.TotalSize, header.HeaderSize));
        Assert.Equal((4u, 2u), (header.PropertyCount, header.DestinationContext));

        // 48 bytes of structure, 20 of IID array, padded to 72, behind 16 bytes of headers.
        var instantiation = TypeSerialization.Deserialize(InstantiationInfo.Ndr, properties[0].Data, out var length);
        Assert.Equal((88u, 88), (instantiation.Size, length));
        Assert.Equal((Clsid, new ComVersion(5, 7)), (instantiation.ClassId, instantiation.ClientVersion));
        Assert.Equal([Iid], instantiation.Iids!);
        Assert.Null(TypeSerialization.Deserialize(LocationInfo.Ndr, properties[2].Data, out _).MachineName);

        // RemoteCreateInstance: ORPCTHIS, a null pUnkOuter, then the properties.
        var stub = request.Encode(This);
        Assert.Equal([0, 0, 0, 0, 0, 0, 2, 0], stub[32..40]);
        Assert.Equal((uint)request.ToObjRef().Encode().Length, BinaryPrimitives.ReadUInt32LittleEndian(stub.AsSpan(40)));
        Assert.Equal("MEOW"u8.ToArray(), stub[48..52]);
        AssertRequest(ActivationRequest.Decode(stub, ActivationOpnum.RemoteCreateInstance, out var orpcThis));
        Assert.Equal(Cid, orpcThis.CausalityId);

        // RemoteGetClassObject has no pUnkOuter.
        stub = request.Encode(This, ActivationOpnum.RemoteGetClassObject);
        Assert.Equal([0, 0, 2, 0], stub[32..36]);
        AssertRequest(ActivationRequest.Decode(stub, ActivationOpnum.RemoteGetClassObject, out _));

        // Cut short, or with the opnum of the other layout, it does not decode.
        Assert.ThrowsAny<WireFormatException>(
            () => ActivationRequest.Decode(stub.AsMemory(0, stub.Length - 8), ActivationOpnum.RemoteGetClassObject, out _));
        Assert.ThrowsAny<WireFormatException>(
            () => ActivationRequest.Decode(stub, ActivationOpnum.RemoteCreateInstance, out _));
        Assert.ThrowsAny<WireFormatException>(
            () => ActivationRequest.FromObjRef(new ActivationRequest(Clsid).ToObjRef()));
    }

    [Fact]
    public void ActivationPropertiesOut()
    {
        var response = ActivationResponse.Decode(new ActivationResponse(Activated().ToObjRef(), HResult.Ok).Encode());
        AssertActivated(response.GetResult());

        // A failed activation has no properties.
        response = ActivationResponse.Decode(new ActivationResponse(null, HResult.AccessDenied).Encode());
        var error = Assert.Throws<RpcException>(response.GetResult);
        Assert.Equal((RpcError.Status, HResult.AccessDenied), (error.Error, error.Status));
        Assert.ThrowsAny<WireFormatException>(new ActivationResponse(null, HResult.Ok).GetResult);
    }

    [Fact]
    public void RemoteActivation()
    {
        var stub = new ActivationRequest(Clsid, Iid).EncodeRemoteActivation(This);

        // ORPCTHIS, the CLSID, two null pointers, ClientImpLevel, Mode, Interfaces, pIIDs, the protocol sequences.
        Assert.Equal(Clsid.ToByteArray(), stub[32..48]);
        Assert.Equal([0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0], stub[48..76]);
        Assert.Equal(Iid.ToByteArray(), stub[76..92]);
        Assert.Equal([1, 0, 0, 0, 1, 0, 0, 0, 7, 0], stub[92..]);
        AssertRequest(ActivationRequest.DecodeRemoteActivation(stub, out var orpcThis, out var mode));
        Assert.Equal((Cid, 0u), (orpcThis.CausalityId, mode));

        Guid[] iids = [Iid, DcomId.IidUnknown];
        var response = RemoteActivationResponse.Decode(
            iids, new RemoteActivationResponse(HResult.Ok, Activated(), 0).Encode());
        Assert.Equal(0u, response.Status);
        AssertActivated(response.Result!);
        response = RemoteActivationResponse.Decode(
            iids, new RemoteActivationResponse(HResult.ClassNotRegistered, null, 0).Encode());
        Assert.Null(response.Result);
        Assert.Equal(HResult.ClassNotRegistered, response.HResult);
    }

    [Fact]
    public void ObjectExporterCalls()
    {
        Assert.Equal(
            [8, 7, 6, 5, 4, 3, 2, 1, 1, 0, 0, 0, 1, 0, 0, 0, 7, 0],
            new ResolveOxid2Request(0x0102_0304_0506_0708).Encode(NdrSyntax.Ndr20));
        foreach (var syntax in Enum.GetValues<NdrSyntax>())
        {
            var request = ResolveOxid2Request.Decode(syntax, new ResolveOxid2Request(Oxid).Encode(syntax));
            Assert.Equal(Oxid, request.Oxid);
            Assert.Equal([TowerId.Tcp], request.ProtocolSequences);
            var alive = ServerAlive2Response.Decode(
                syntax, new ServerAlive2Response(new(5, 7), Bindings, 0).Encode(syntax));
            Assert.Equal((new ComVersion(5, 7), 0u), (alive.Version, alive.Status));
            AssertEqual(Bindings, alive.Bindings);
            var resolved = ResolveOxid2Response.Decode(
                syntax, new ResolveOxid2Response(Bindings, Ipid, 2, new(5, 7), 0).Encode(syntax));
            Assert.Equal((Ipid, 2u, 0u), (resolved.RemUnknownIpid, resolved.AuthenticationHint, resolved.Status));
            AssertEqual(Bindings, resolved.Bindings);
        }
    }

    [Fact]
    public void ComplexPing()
    {
        // SETID, sequence, counts, then each top-level pointer followed by its referent.
        var stub = new ComplexPingRequest(0, 1, [0x0102_0304_0506_0708], []).Encode(NdrSyntax.Ndr20);
        Assert.Equal([0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0], stub[..14]);
        Assert.Equal([0, 0, 2, 0, 1, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0], stub[16..]);
        var request = ComplexPingRequest.Decode(NdrSyntax.Ndr20, stub);
        Assert.Equal([0x0102_0304_0506_0708], request.Added);
        Assert.Empty(request.Removed);
        var response = new ComplexPingResponse(42, 0, 0);
        Assert.Equal(response, ComplexPingResponse.Decode(NdrSyntax.Ndr20, response.Encode(NdrSyntax.Ndr20)));
    }

    [Fact]
    public void RemUnknownCalls()
    {
        // ORPCTHIS, the IPID, cRefs, cIids, then the conformant IID array.
        var stub = new RemQueryInterfaceRequest(Ipid, 1, [DcomId.IidUnknown]).Encode(This);
        Assert.Equal(32 + 16 + 4 + 2 + 2 + 4 + 16, stub.Length);
        Assert.Equal([.. Ipid.ToByteArray(), 1, 0, 0, 0, 1, 0], stub[32..54]);
        Assert.Equal([1, 0, 0, 0, .. DcomId.IidUnknown.ToByteArray()], stub[56..]);
        var query = RemQueryInterfaceRequest.Decode(stub, out _);
        Assert.Equal((Ipid, 1u, DcomId.IidUnknown), (query.Ipid, query.References, Assert.Single(query.Iids)));

        var reference = new RemInterfaceRef { Ipid = Ipid, PublicReferences = 5 };
        stub = new RemReferencesRequest([reference]).Encode(This);
        Assert.Equal(32 + 2 + 2 + 4 + 24, stub.Length);
        Assert.Equal([reference], RemReferencesRequest.Decode(stub, out _).References);

        var result = new RemQiResult { Reference = Reference };
        Assert.Equal(
            [result], RemQueryInterfaceResponse.Decode(new RemQueryInterfaceResponse([result], 0).Encode()).Results);
        Assert.Empty(RemQueryInterfaceResponse.Decode(new RemQueryInterfaceResponse([], 1).Encode()).Results);
        Assert.Equal([1u, 2u], RemAddRefResponse.Decode(new RemAddRefResponse([1, 2], 0).Encode()).Results);
        Assert.Equal(
            HResult.InvalidObject, RemReleaseResponse.Decode(new RemReleaseResponse(HResult.InvalidObject).Encode()).HResult);
    }

    private static ActivationResult Activated() => new()
    {
        Oxid = Oxid,
        OxidBindings = Bindings,
        RemUnknownIpid = Cid,
        AuthenticationHint = 2,
        ServerVersion = new(5, 7),
        Interfaces =
        [
            new(Iid, HResult.Ok, new ObjRef.Standard(Iid, Reference, Bindings)),
            new(DcomId.IidUnknown, HResult.NoInterface, null),
        ],
    };

    private static void AssertActivated(ActivationResult result)
    {
        Assert.Equal((Oxid, Cid, new ComVersion(5, 7)), (result.Oxid, result.RemUnknownIpid, result.ServerVersion));
        AssertEqual(Bindings, result.OxidBindings);
        Assert.Equal(Reference, result.Interface(Iid)!.Reference);
        Assert.Null(result.Interface(DcomId.IidUnknown));
        Assert.Equal(HResult.NoInterface, result.Interfaces[1].HResult);
    }

    private static void AssertRequest(ActivationRequest request)
    {
        Assert.Equal((Clsid, new ComVersion(5, 7)), (request.Clsid, request.ClientVersion));
        Assert.Equal([Iid], request.Iids);
        Assert.Equal([TowerId.Tcp], request.ProtocolSequences);
    }

    private static void AssertEqual(DualStringArray expected, DualStringArray actual)
    {
        Assert.Equal(expected.StringBindings, actual.StringBindings);
        Assert.Equal(expected.SecurityBindings, actual.SecurityBindings);
    }
}
