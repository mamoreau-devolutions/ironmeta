using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Wmio;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary>
/// An asynchronous <c>IWbemServices</c> call ([MS-WMI] 3.1.1.1.3): what it asks, without the flags, the context and the
/// client's <c>IWbemObjectSink</c>, which every one takes. The response is a <see cref="StatusResponse"/>.
/// </summary>
public abstract record AsyncCall
{
    private AsyncCall()
    {
    }

    /// <summary>The class or instance at a path.</summary>
    public sealed record GetObject(string Path) : AsyncCall;

    /// <summary>Creates or updates a class.</summary>
    public sealed record PutClass(EncodingUnit? Class) : AsyncCall;

    public sealed record DeleteClass(string ClassName) : AsyncCall;

    /// <summary>The subclasses of a class, or every class for an empty name.</summary>
    public sealed record CreateClassEnum(string Superclass) : AsyncCall;

    /// <summary>Creates or updates an instance.</summary>
    public sealed record PutInstance(EncodingUnit? Instance) : AsyncCall;

    public sealed record DeleteInstance(string Path) : AsyncCall;

    /// <summary>The instances of a class.</summary>
    public sealed record CreateInstanceEnum(string ClassName) : AsyncCall;

    /// <summary>A WQL query.</summary>
    public sealed record ExecQuery(string Query, string Language = "WQL") : AsyncCall;

    /// <summary>A WQL event query: events come until the call is cancelled.</summary>
    public sealed record ExecNotificationQuery(string Query, string Language = "WQL") : AsyncCall;

    /// <summary>A method of the class or instance at a path, with its input parameters.</summary>
    public sealed record ExecMethod(string Path, string Method, EncodingUnit? Input = null) : AsyncCall;

    /// <summary>The operation number on <c>IWbemServices</c>.</summary>
    public ushort Opnum => this switch
    {
        GetObject => ServicesOpnum.GetObjectAsync,
        PutClass => ServicesOpnum.PutClassAsync,
        DeleteClass => ServicesOpnum.DeleteClassAsync,
        CreateClassEnum => ServicesOpnum.CreateClassEnumAsync,
        PutInstance => ServicesOpnum.PutInstanceAsync,
        DeleteInstance => ServicesOpnum.DeleteInstanceAsync,
        CreateInstanceEnum => ServicesOpnum.CreateInstanceEnumAsync,
        ExecQuery => ServicesOpnum.ExecQueryAsync,
        ExecNotificationQuery => ServicesOpnum.ExecNotificationQueryAsync,
        ExecMethod => ServicesOpnum.ExecMethodAsync,
        _ => throw new InvalidOperationException(),
    };
}

/// <summary>The request of an <see cref="AsyncCall"/>.</summary>
/// <param name="Call">What it asks.</param>
/// <param name="Sink">The client's <c>IWbemObjectSink</c>, which receives the results.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record AsyncCallRequest(AsyncCall Call, ObjRef Sink, int Flags = 0, WbemContext? Context = null)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        switch (Call)
        {
            case AsyncCall.GetObject c:
                Bstr.Write(e, c.Path);
                break;
            case AsyncCall.PutClass c:
                e.WriteObject(c.Class);
                break;
            case AsyncCall.DeleteClass c:
                Bstr.Write(e, c.ClassName);
                break;
            case AsyncCall.CreateClassEnum c:
                Bstr.Write(e, c.Superclass);
                break;
            case AsyncCall.PutInstance c:
                e.WriteObject(c.Instance);
                break;
            case AsyncCall.DeleteInstance c:
                Bstr.Write(e, c.Path);
                break;
            case AsyncCall.CreateInstanceEnum c:
                Bstr.Write(e, c.ClassName);
                break;
            case AsyncCall.ExecQuery c:
                Bstr.Write(e, c.Language);
                Bstr.Write(e, c.Query);
                break;
            case AsyncCall.ExecNotificationQuery c:
                Bstr.Write(e, c.Language);
                Bstr.Write(e, c.Query);
                break;
            case AsyncCall.ExecMethod c:
                Bstr.Write(e, c.Path);
                Bstr.Write(e, c.Method);
                break;
        }

        e.WriteInt32(Flags);
        e.WriteContext(Context);
        if (Call is AsyncCall.ExecMethod method)
        {
            e.WriteObject(method.Input);
        }

        e.WriteReference(Sink);
    });

    /// <param name="opnum">The operation: one of the <c>Async</c> ones of <see cref="ServicesOpnum"/>.</param>
    /// <param name="stub">The request stub.</param>
    /// <param name="orpcThis">The <c>ORPCTHIS</c>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The operation is not an asynchronous call.</exception>
    public static AsyncCallRequest Decode(ushort opnum, ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        if (opnum is < ServicesOpnum.GetObjectAsync or > ServicesOpnum.ExecMethodAsync || opnum % 2 == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(opnum), opnum, "not an asynchronous IWbemServices call");
        }

        orpcThis = Orpc.DecodeRequest(stub, out var d);
        AsyncCall call = opnum switch
        {
            ServicesOpnum.GetObjectAsync => new AsyncCall.GetObject(d.ReadText()),
            ServicesOpnum.PutClassAsync => new AsyncCall.PutClass(d.ReadObject()),
            ServicesOpnum.DeleteClassAsync => new AsyncCall.DeleteClass(d.ReadText()),
            ServicesOpnum.CreateClassEnumAsync => new AsyncCall.CreateClassEnum(d.ReadText()),
            ServicesOpnum.PutInstanceAsync => new AsyncCall.PutInstance(d.ReadObject()),
            ServicesOpnum.DeleteInstanceAsync => new AsyncCall.DeleteInstance(d.ReadText()),
            ServicesOpnum.CreateInstanceEnumAsync => new AsyncCall.CreateInstanceEnum(d.ReadText()),
            ServicesOpnum.ExecQueryAsync => new AsyncCall.ExecQuery(Language: d.ReadText(), Query: d.ReadText()),
            ServicesOpnum.ExecNotificationQueryAsync =>
                new AsyncCall.ExecNotificationQuery(Language: d.ReadText(), Query: d.ReadText()),
            _ => new AsyncCall.ExecMethod(d.ReadText(), d.ReadText()),
        };
        var flags = d.ReadInt32();
        var context = d.ReadContext();
        if (call is AsyncCall.ExecMethod method)
        {
            call = method with { Input = d.ReadObject() };
        }

        return new(call, ReadSink(d), flags, context);
    }

    internal static ObjRef ReadSink(NdrDecoder decoder) =>
        decoder.ReadReference() ?? throw new WireFormatException("the IWbemObjectSink is null");
}

/// <summary>
/// <c>IWbemServices::CancelAsyncCall</c>: cancels the calls whose results go to <paramref name="Sink"/>. The response is a
/// <see cref="StatusResponse"/>.
/// </summary>
public sealed record CancelAsyncCallRequest(ObjRef Sink)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e => e.WriteReference(Sink));

    public static CancelAsyncCallRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(AsyncCallRequest.ReadSink(d));
    }
}

/// <summary>
/// <c>IEnumWbemClassObject::NextAsync</c> ([MS-WMI] 3.1.4.4.3): the next objects of the enumerator, delivered to a sink. The
/// final status is <see cref="WbemStatus.False"/> when the enumeration ends first. The response is a
/// <see cref="StatusResponse"/>.
/// </summary>
public sealed record NextAsyncRequest(uint Count, ObjRef Sink)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteUInt32(Count);
        e.WriteReference(Sink);
    });

    public static NextAsyncRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadUInt32(), AsyncCallRequest.ReadSink(d));
    }
}

/// <summary>
/// <c>IWbemServices::QueryObjectSink</c> ([MS-WMI] 3.1.4.3.3): the <c>IWbemObjectSink</c> of the server for the namespace, to
/// which a client indicates events. The response is an <see cref="InterfaceResponse"/>.
/// </summary>
/// <param name="Flags">Must be 0.</param>
public sealed record QueryObjectSinkRequest(int Flags = 0)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e => e.WriteInt32(Flags));

    public static QueryObjectSinkRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadInt32());
    }
}

/// <summary>
/// <c>IWbemObjectSink::Indicate</c> ([MS-WMI] 3.1.4.2): results, or events. The response is a <see cref="StatusResponse"/>.
/// </summary>
public sealed record IndicateRequest(IReadOnlyList<EncodingUnit> Objects)
{
    private static readonly NdrType<MInterfacePointer?[]> ObjectsNdr = Conformant(Unique(MInterfacePointer.Ndr));

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteInt32(Objects.Count);
        e.WriteValue(ObjectsNdr, [.. Objects.Select(ClassObject.ToInterface)]);
    });

    public static IndicateRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var count = d.ReadInt32();
        var pointers = d.ReadValue(ObjectsNdr);
        if (count != pointers.Length)
        {
            throw new WireFormatException(
                $"IWbemObjectSink::Indicate: {count} objects announced, {pointers.Length} sent");
        }

        return new(EnumNextResponse.ClassObjects(pointers));
    }
}

/// <summary>
/// <c>IWbemObjectSink::SetStatus</c> ([MS-WMI] 3.1.4.2): the end of an operation, or its progress. The response is a
/// <see cref="StatusResponse"/>.
/// </summary>
/// <param name="Flags"><see cref="Complete"/> or <see cref="Progress"/>.</param>
/// <param name="Status">The result of the operation, as its synchronous form returns it, or the progress.</param>
public sealed record SetStatusRequest(int Flags, WbemStatus Status)
{
    /// <summary><c>WBEM_STATUS_COMPLETE</c>: the operation is over.</summary>
    public const int Complete = 0;

    /// <summary><c>WBEM_STATUS_PROGRESS</c>: the operation goes on, see <see cref="WbemFlags.SendStatus"/>.</summary>
    public const int Progress = 2;

    /// <summary>The result string: the path of the instance that was written.</summary>
    public string? Text { get; init; }

    /// <summary>An error object, an <c>__ExtendedStatus</c>.</summary>
    public EncodingUnit? ErrorObject { get; init; }

    /// <summary>Whether the operation is over.</summary>
    public bool IsComplete => Flags == Complete;

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteInt32(Flags);
        e.WriteStatus(Status);
        Bstr.Write(e, Text);
        e.WriteObject(ErrorObject);
    });

    public static SetStatusRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadInt32(), d.ReadStatus()) { Text = Bstr.Read(d), ErrorObject = d.ReadObject() };
    }
}
