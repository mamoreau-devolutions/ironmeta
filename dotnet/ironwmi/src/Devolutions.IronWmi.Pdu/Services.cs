using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Wmio;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary><c>IWbemServices::GetObject</c>: a class or an instance. The response is an <see cref="ObjectResponse"/>.</summary>
/// <param name="Path">Such as <c>Win32_Process</c> or <c>Win32_Process.Handle="4"</c>.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record GetObjectRequest(string Path, int Flags = 0, WbemContext? Context = null)
{
    /// <summary>Whether the client asks for the object.</summary>
    public bool WantsObject { get; init; } = true;

    /// <summary>
    /// Whether the client asks for the <c>IWbemCallResult</c> of a semisynchronous call; by default, when the flags ask for
    /// one.
    /// </summary>
    public bool WantsCallResult { get; init; } = (Flags & WbemFlags.ReturnImmediately) != 0;

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Bstr.Write(e, Path);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
        e.WriteInOut(WantsObject);
        e.WriteInOut(WantsCallResult);
    });

    public static GetObjectRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadText(), d.ReadInt32(), d.ReadContext())
        {
            WantsObject = d.ReadInOut(out _),
            WantsCallResult = d.ReadInOut(out _),
        };
    }
}

/// <summary>
/// <c>IWbemServices::PutInstance</c> or <c>PutClass</c>: creates or updates an object. The response is a
/// <see cref="CallResponse"/>.
/// </summary>
/// <param name="Object">The instance or the class; null only when decoded, from a client that sent none.</param>
/// <param name="Flags">
/// <see cref="WbemFlags.CreateOrUpdate"/>, <see cref="WbemFlags.UpdateOnly"/> or <see cref="WbemFlags.CreateOnly"/>, among
/// others.
/// </param>
/// <param name="Context">The context of the call.</param>
public sealed record PutObjectRequest(EncodingUnit? Object, int Flags = 0, WbemContext? Context = null)
{
    /// <summary>See <see cref="GetObjectRequest.WantsCallResult"/>.</summary>
    public bool WantsCallResult { get; init; } = (Flags & WbemFlags.ReturnImmediately) != 0;

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteObject(Object);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
        e.WriteInOut(WantsCallResult);
    });

    public static PutObjectRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadObject(), d.ReadInt32(), d.ReadContext()) { WantsCallResult = d.ReadInOut(out _) };
    }
}

/// <summary>
/// <c>IWbemServices::DeleteInstance</c>, or <c>DeleteClass</c>, which deletes the class, its subclasses and their instances.
/// The response is a <see cref="CallResponse"/>.
/// </summary>
/// <param name="Path">The path of the instance, or the name of the class.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record DeleteObjectRequest(string Path, int Flags = 0, WbemContext? Context = null)
{
    /// <summary>See <see cref="GetObjectRequest.WantsCallResult"/>.</summary>
    public bool WantsCallResult { get; init; } = (Flags & WbemFlags.ReturnImmediately) != 0;

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Bstr.Write(e, Path);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
        e.WriteInOut(WantsCallResult);
    });

    public static DeleteObjectRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadText(), d.ReadInt32(), d.ReadContext()) { WantsCallResult = d.ReadInOut(out _) };
    }
}

/// <summary>
/// <c>IWbemServices::CreateInstanceEnum</c>, or <c>CreateClassEnum</c>. The response is an <see cref="InterfaceResponse"/>
/// with an <c>IEnumWbemClassObject</c>.
/// </summary>
/// <param name="ClassName">The class; for <c>CreateClassEnum</c>, the superclass, empty for every class.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record CreateEnumRequest(string ClassName, int Flags = 0, WbemContext? Context = null)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Bstr.Write(e, ClassName);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
    });

    public static CreateEnumRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadText(), d.ReadInt32(), d.ReadContext());
    }
}

/// <summary>
/// <c>IWbemServices::ExecMethod</c>. The response is an <see cref="ObjectResponse"/> with the output parameters.
/// </summary>
/// <param name="Path">The path of the class or instance.</param>
/// <param name="Method">The method.</param>
/// <param name="Input">An instance of the input signature of the method; null for no input parameters.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record ExecMethodRequest(
    string Path, string Method, EncodingUnit? Input = null, int Flags = 0, WbemContext? Context = null)
{
    /// <summary>See <see cref="GetObjectRequest.WantsObject"/>.</summary>
    public bool WantsObject { get; init; } = true;

    /// <summary>See <see cref="GetObjectRequest.WantsCallResult"/>.</summary>
    public bool WantsCallResult { get; init; } = (Flags & WbemFlags.ReturnImmediately) != 0;

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Bstr.Write(e, Path);
        Bstr.Write(e, Method);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
        e.WriteObject(Input);
        e.WriteInOut(WantsObject);
        e.WriteInOut(WantsCallResult);
    });

    public static ExecMethodRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var path = d.ReadText();
        var method = d.ReadText();
        var flags = d.ReadInt32();
        var context = d.ReadContext();
        return new(path, method, d.ReadObject(), flags, context)
        {
            WantsObject = d.ReadInOut(out _),
            WantsCallResult = d.ReadInOut(out _),
        };
    }
}

/// <summary>The response of <c>GetObject</c> (the object) or <c>ExecMethod</c> (the output parameters).</summary>
/// <param name="Object">
/// The object; null on failure, for a method without output parameters, or for a semisynchronous call.
/// </param>
/// <param name="CallResult">The <c>IWbemCallResult</c> of a semisynchronous call. The caller owns its references.</param>
/// <param name="Status">The HRESULT.</param>
public sealed record ObjectResponse(EncodingUnit? Object, ObjRef? CallResult, WbemStatus Status)
{
    /// <param name="wantsObject">Whether the client asked for the object.</param>
    /// <param name="wantsCallResult">Whether the client asked for the call result.</param>
    public byte[] Encode(bool wantsObject = true, bool wantsCallResult = false) => Orpc.EncodeResponse(e =>
    {
        e.WriteInOut(wantsObject, Object is null ? null : ClassObject.ToInterface(Object));
        e.WriteInOut(wantsCallResult, CallResult is null ? null : new MInterfacePointer(CallResult));
        e.WriteStatus(Status);
    });

    public static ObjectResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        d.ReadInOut(out var pointer);
        d.ReadInOut(out var callResult);
        var status = d.ReadStatus();
        return new(Parameters.ObjectOf(pointer, status), callResult?.ToObjRef(), status);
    }
}

/// <summary>
/// The response of <c>PutInstance</c>, <c>PutClass</c>, <c>DeleteInstance</c> or <c>DeleteClass</c>.
/// </summary>
/// <param name="CallResult">The <c>IWbemCallResult</c> of a semisynchronous call. The caller owns its references.</param>
/// <param name="Status">The HRESULT.</param>
public sealed record CallResponse(ObjRef? CallResult, WbemStatus Status)
{
    /// <param name="wantsCallResult">Whether the client asked for the call result.</param>
    public byte[] Encode(bool wantsCallResult = false) => Orpc.EncodeResponse(e =>
    {
        e.WriteInOut(wantsCallResult, CallResult is null ? null : new MInterfacePointer(CallResult));
        e.WriteStatus(Status);
    });

    public static CallResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        d.ReadInOut(out var callResult);
        return new(callResult?.ToObjRef(), d.ReadStatus());
    }
}

/// <summary><c>IWbemServices::OpenNamespace</c>. The response is a <see cref="NamespaceResponse"/>.</summary>
/// <param name="Namespace">The namespace, relative to the current one.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record OpenNamespaceRequest(string Namespace, int Flags = 0, WbemContext? Context = null)
{
    /// <summary>
    /// Whether the client asks for the <c>IWbemServices</c>: not in a semisynchronous call, which returns none (Windows
    /// answers <c>WBEM_E_INVALID_PARAMETER</c> otherwise).
    /// </summary>
    public bool WantsServices { get; init; } = (Flags & WbemFlags.ReturnImmediately) == 0;

    /// <summary>See <see cref="GetObjectRequest.WantsCallResult"/>.</summary>
    public bool WantsCallResult { get; init; } = (Flags & WbemFlags.ReturnImmediately) != 0;

    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Bstr.Write(e, Namespace);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
        e.WriteInOut(WantsServices);
        e.WriteInOut(WantsCallResult);
    });

    public static OpenNamespaceRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadText(), d.ReadInt32(), d.ReadContext())
        {
            WantsServices = d.ReadInOut(out _),
            WantsCallResult = d.ReadInOut(out _),
        };
    }
}

/// <summary>The response of <c>IWbemServices::OpenNamespace</c>. The caller owns the references of both.</summary>
/// <param name="Services">The <c>IWbemServices</c>; null on failure, or for a semisynchronous call.</param>
/// <param name="CallResult">The <c>IWbemCallResult</c> of a semisynchronous call.</param>
/// <param name="Status">The HRESULT.</param>
public sealed record NamespaceResponse(ObjRef? Services, ObjRef? CallResult, WbemStatus Status)
{
    /// <param name="wantsServices">Whether the client asked for the services.</param>
    /// <param name="wantsCallResult">Whether the client asked for the call result.</param>
    public byte[] Encode(bool wantsServices = true, bool wantsCallResult = false) => Orpc.EncodeResponse(e =>
    {
        e.WriteInOut(wantsServices, Services is null ? null : new MInterfacePointer(Services));
        e.WriteInOut(wantsCallResult, CallResult is null ? null : new MInterfacePointer(CallResult));
        e.WriteStatus(Status);
    });

    public static NamespaceResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        d.ReadInOut(out var services);
        d.ReadInOut(out var callResult);
        return new(services?.ToObjRef(), callResult?.ToObjRef(), d.ReadStatus());
    }
}

/// <summary>
/// The request of every method of <c>IWbemCallResult</c>. That of <c>GetResultServices</c> answers with an
/// <see cref="InterfaceResponse"/>.
/// </summary>
/// <param name="Timeout">
/// How long to wait for the end of the operation at most, in milliseconds, or <see cref="WbemTimeout.Infinite"/>.
/// </param>
public sealed record CallResultRequest(int Timeout)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e => e.WriteInt32(Timeout));

    public static CallResultRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadInt32());
    }
}

/// <summary>The response of <c>IWbemCallResult::GetResultObject</c>.</summary>
public sealed record ResultObjectResponse(EncodingUnit? Object, WbemStatus Status)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteObject(Object);
        e.WriteStatus(Status);
    });

    public static ResultObjectResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        var pointer = d.ReadInterface();
        var status = d.ReadStatus();
        return new(Parameters.ObjectOf(pointer, status), status);
    }
}

/// <summary>The response of <c>IWbemCallResult::GetResultString</c>.</summary>
/// <param name="Value">The path of the instance that <c>PutInstance</c> wrote.</param>
/// <param name="Status">The HRESULT.</param>
public sealed record ResultStringResponse(string? Value, WbemStatus Status)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        Bstr.Write(e, Value);
        e.WriteStatus(Status);
    });

    public static ResultStringResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        return new(Bstr.Read(d), d.ReadStatus());
    }
}

/// <summary>The response of <c>IWbemCallResult::GetCallStatus</c>.</summary>
/// <param name="Operation">The status of the operation.</param>
/// <param name="Status">The status of this call.</param>
public sealed record CallStatusResponse(WbemStatus Operation, WbemStatus Status)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteStatus(Operation);
        e.WriteStatus(Status);
    });

    public static CallStatusResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        return new(d.ReadStatus(), d.ReadStatus());
    }
}
