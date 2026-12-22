using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.Connector;

/// <summary>
/// The operations of <c>IWbemServices</c>. Those named <c>Start</c> are semisynchronous: they return at once an
/// <c>IWbemCallResult</c>, for a <see cref="CallResultOperation"/>. The caller owns the references of the interfaces returned.
/// </summary>
public static class ServicesOperation
{
    private const string GetObjectName = "IWbemServices::GetObject";
    private const string ExecMethodName = "IWbemServices::ExecMethod";
    private const string PutInstanceName = "IWbemServices::PutInstance";
    private const string DeleteInstanceName = "IWbemServices::DeleteInstance";
    private const string PutClassName = "IWbemServices::PutClass";
    private const string DeleteClassName = "IWbemServices::DeleteClass";
    private const string OpenNamespaceName = "IWbemServices::OpenNamespace";

    /// <summary>The flags of an enumeration by default: semisynchronous and forward-only.</summary>
    public const int EnumerationFlags = WbemFlags.ReturnImmediately | WbemFlags.ForwardOnly;

    /// <summary>
    /// A class (<c>Win32_Process</c>) or an instance (<c>Win32_Process.Handle="4"</c>).
    /// </summary>
    public static WmiOperation<EncodingUnit> GetObject(string path, int flags = 0, WbemContext? context = null) => new(
        GetObjectName,
        ServicesOpnum.GetObject,
        new GetObjectRequest(path, flags & ~WbemFlags.ReturnImmediately, context).Encode,
        stub =>
        {
            var response = ObjectResponse.Decode(stub);
            WmiException.ThrowIfFailed(GetObjectName, response.Status);
            return Operations.Required(GetObjectName, response.Object);
        });

    public static WmiOperation<ObjRef> StartGetObject(string path, int flags = 0, WbemContext? context = null) =>
        StartObject(
            GetObjectName,
            ServicesOpnum.GetObject,
            new GetObjectRequest(path, flags | WbemFlags.ReturnImmediately, context).Encode);

    /// <summary>
    /// Calls a method of the class or instance at <paramref name="path"/>, and returns its output parameters, the
    /// <c>ReturnValue</c> included; null for a method without any.
    /// </summary>
    /// <param name="path">The path.</param>
    /// <param name="method">The method.</param>
    /// <param name="input">An instance of its input signature: see <see cref="Method.InputParameters"/>.</param>
    /// <param name="flags">See <see cref="WbemFlags"/>.</param>
    /// <param name="context">The context of the call.</param>
    public static WmiOperation<InstanceType?> ExecMethod(
        string path, string method, InstanceType? input = null, int flags = 0, WbemContext? context = null) => new(
        ExecMethodName,
        ServicesOpnum.ExecMethod,
        new ExecMethodRequest(path, method, Unit(input), flags & ~WbemFlags.ReturnImmediately, context).Encode,
        stub =>
        {
            var response = ObjectResponse.Decode(stub);
            WmiException.ThrowIfFailed(ExecMethodName, response.Status);
            return CallResultOperation.OutputParameters(response.Object);
        });

    /// <summary>See <see cref="ExecMethod"/>.</summary>
    public static WmiOperation<ObjRef> StartExecMethod(
        string path, string method, InstanceType? input = null, int flags = 0, WbemContext? context = null) =>
        StartObject(
            ExecMethodName,
            ServicesOpnum.ExecMethod,
            new ExecMethodRequest(path, method, Unit(input), flags | WbemFlags.ReturnImmediately, context).Encode);

    /// <summary>Creates or updates an instance.</summary>
    public static WmiOperation<WbemStatus> PutInstance(
        InstanceType instance, int flags = WbemFlags.CreateOrUpdate, WbemContext? context = null) => Call(
        PutInstanceName,
        ServicesOpnum.PutInstance,
        new PutObjectRequest(instance, flags & ~WbemFlags.ReturnImmediately, context).Encode);

    /// <summary>See <see cref="PutInstance"/>.</summary>
    public static WmiOperation<ObjRef> StartPutInstance(
        InstanceType instance, int flags = WbemFlags.CreateOrUpdate, WbemContext? context = null) => StartCall(
        PutInstanceName,
        ServicesOpnum.PutInstance,
        new PutObjectRequest(instance, flags | WbemFlags.ReturnImmediately, context).Encode);

    /// <summary>Deletes the instance at <paramref name="path"/>.</summary>
    public static WmiOperation<WbemStatus> DeleteInstance(string path, int flags = 0, WbemContext? context = null) =>
        Call(
            DeleteInstanceName,
            ServicesOpnum.DeleteInstance,
            new DeleteObjectRequest(path, flags & ~WbemFlags.ReturnImmediately, context).Encode);

    /// <summary>See <see cref="DeleteInstance"/>.</summary>
    public static WmiOperation<ObjRef> StartDeleteInstance(string path, int flags = 0, WbemContext? context = null) =>
        StartCall(
            DeleteInstanceName,
            ServicesOpnum.DeleteInstance,
            new DeleteObjectRequest(path, flags | WbemFlags.ReturnImmediately, context).Encode);

    /// <summary>Creates or updates a class.</summary>
    public static WmiOperation<WbemStatus> PutClass(
        ClassType classType, int flags = WbemFlags.CreateOrUpdate, WbemContext? context = null) => Call(
        PutClassName,
        ServicesOpnum.PutClass,
        new PutObjectRequest(ObjectBlock.Class(classType), flags & ~WbemFlags.ReturnImmediately, context).Encode);

    /// <summary>Deletes a class, its subclasses and their instances.</summary>
    public static WmiOperation<WbemStatus> DeleteClass(string className, int flags = 0, WbemContext? context = null) =>
        Call(
            DeleteClassName,
            ServicesOpnum.DeleteClass,
            new DeleteObjectRequest(className, flags & ~WbemFlags.ReturnImmediately, context).Encode);

    /// <summary>
    /// The instances of a class and, without <see cref="WbemFlags.Shallow"/>, of its subclasses: an
    /// <c>IEnumWbemClassObject</c>, for a <see cref="QueryEnumeration"/>.
    /// </summary>
    public static WmiOperation<ObjRef> CreateInstanceEnum(
        string className, int flags = EnumerationFlags, WbemContext? context = null) => Operations.Interface(
        "IWbemServices::CreateInstanceEnum",
        ServicesOpnum.CreateInstanceEnum,
        new CreateEnumRequest(className, flags, context).Encode);

    /// <summary>
    /// The subclasses of a class, or every class for an empty name; with <see cref="WbemFlags.Shallow"/>, the immediate ones:
    /// an <c>IEnumWbemClassObject</c>.
    /// </summary>
    public static WmiOperation<ObjRef> CreateClassEnum(
        string superclass, int flags = EnumerationFlags, WbemContext? context = null) => Operations.Interface(
        "IWbemServices::CreateClassEnum",
        ServicesOpnum.CreateClassEnum,
        new CreateEnumRequest(superclass, flags, context).Encode);

    /// <summary>A WQL query: an <c>IEnumWbemClassObject</c>.</summary>
    public static WmiOperation<ObjRef> ExecQuery(
        string wql, int flags = EnumerationFlags, WbemContext? context = null) => Operations.Interface(
        "IWbemServices::ExecQuery", ServicesOpnum.ExecQuery, new ExecQueryRequest(wql, flags, context).Encode);

    /// <summary>
    /// A WQL event query, such as
    /// <c>SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'</c>: an
    /// <c>IEnumWbemClassObject</c> that never ends by itself. Servers require <see cref="EnumerationFlags"/>.
    /// </summary>
    public static WmiOperation<ObjRef> ExecNotificationQuery(
        string wql, int flags = EnumerationFlags, WbemContext? context = null) => Operations.Interface(
        "IWbemServices::ExecNotificationQuery",
        ServicesOpnum.ExecNotificationQuery,
        new ExecQueryRequest(wql, flags, context).Encode);

    /// <summary>The <c>IWbemServices</c> of a namespace relative to the current one.</summary>
    public static WmiOperation<ObjRef> OpenNamespace(string ns, int flags = 0, WbemContext? context = null) => new(
        OpenNamespaceName,
        ServicesOpnum.OpenNamespace,
        new OpenNamespaceRequest(ns, flags & ~WbemFlags.ReturnImmediately, context).Encode,
        stub =>
        {
            var response = NamespaceResponse.Decode(stub);
            WmiException.ThrowIfFailed(OpenNamespaceName, response.Status);
            return Operations.Required(OpenNamespaceName, response.Services);
        });

    /// <summary>See <see cref="OpenNamespace"/>.</summary>
    public static WmiOperation<ObjRef> StartOpenNamespace(string ns, int flags = 0, WbemContext? context = null) => new(
        OpenNamespaceName,
        ServicesOpnum.OpenNamespace,
        new OpenNamespaceRequest(ns, flags | WbemFlags.ReturnImmediately, context).Encode,
        stub =>
        {
            var response = NamespaceResponse.Decode(stub);
            WmiException.ThrowIfFailed(OpenNamespaceName, response.Status);
            return Operations.Required(OpenNamespaceName, response.CallResult);
        });

    /// <summary>The <c>IWbemObjectSink</c> of the server, to which a client indicates events.</summary>
    public static WmiOperation<ObjRef> QueryObjectSink() => Operations.Interface(
        "IWbemServices::QueryObjectSink", ServicesOpnum.QueryObjectSink, new QueryObjectSinkRequest().Encode);

    private static EncodingUnit? Unit(InstanceType? instance) =>
        instance is null ? null : new EncodingUnit(ObjectBlock.Instance(instance));

    private static WmiOperation<ObjRef> StartObject(string name, ushort opnum, Func<OrpcThis, byte[]> encode) =>
        new(name, opnum, encode, stub =>
        {
            var response = ObjectResponse.Decode(stub);
            WmiException.ThrowIfFailed(name, response.Status);
            return Operations.Required(name, response.CallResult);
        });

    private static WmiOperation<WbemStatus> Call(string name, ushort opnum, Func<OrpcThis, byte[]> encode) =>
        new(name, opnum, encode, stub =>
        {
            var status = CallResponse.Decode(stub).Status;
            WmiException.ThrowIfFailed(name, status);
            return status;
        });

    private static WmiOperation<ObjRef> StartCall(string name, ushort opnum, Func<OrpcThis, byte[]> encode) =>
        new(name, opnum, encode, stub =>
        {
            var response = CallResponse.Decode(stub);
            WmiException.ThrowIfFailed(name, response.Status);
            return Operations.Required(name, response.CallResult);
        });
}

/// <summary>The operations of <c>IWbemObjectSink</c>, on the sink of a server.</summary>
public static class ObjectSinkOperation
{
    /// <summary>Raises the events <paramref name="events"/>.</summary>
    public static WmiOperation<WbemStatus> Indicate(IReadOnlyList<EncodingUnit> events) => Operations.Status(
        "IWbemObjectSink::Indicate", ObjectSinkOpnum.Indicate, new IndicateRequest(events).Encode);

    public static WmiOperation<WbemStatus> SetStatus(SetStatusRequest status)
    {
        ArgumentNullException.ThrowIfNull(status);
        return Operations.Status("IWbemObjectSink::SetStatus", ObjectSinkOpnum.SetStatus, status.Encode);
    }
}
