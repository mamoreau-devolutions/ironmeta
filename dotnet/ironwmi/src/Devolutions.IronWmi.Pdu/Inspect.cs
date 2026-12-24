using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Wmio;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary>One target of <see cref="WmiCall.ReconnectRefresher"/>.</summary>
/// <param name="IsEnumeration">Whether it is the instances of a class, or one object.</param>
/// <param name="Path">The class, or the path of the object.</param>
public sealed record RefreshTarget(bool IsEnumeration, string Path);

/// <summary>An input parameter of <see cref="WmiCall.ExecMethod"/>.</summary>
/// <param name="Name">The name, in the case that the client uses.</param>
/// <param name="Value">The value, of the type that the client says.</param>
public sealed record MethodArgument(string Name, CimValue Value)
{
    /// <summary>Without the value, which may be a password.</summary>
    public override string ToString() => $"{nameof(MethodArgument)} {{ Name = {Name} }}";
}

/// <summary>
/// What a WMI call over DCOM asks, read from its request stub ([MS-WMI] 3.1.4), for a proxy or a gateway that sees the calls
/// in the clear and decides which go through.
/// </summary>
public abstract record WmiCall
{
    private WmiCall()
    {
    }

    /// <summary>The interfaces whose calls name targets: those that <see cref="Decode"/> reads.</summary>
    public static IReadOnlyList<Guid> InspectedInterfaces { get; } =
    [
        WmiId.IidWbemLevel1Login,
        WmiId.IidWbemServices,
        WmiId.IidWbemRefreshingServices,
        WmiId.IidWbemBackupRestore,
        WmiId.IidWbemBackupRestoreEx,
        WmiId.IidWbemObjectSink,
    ];

    /// <summary>
    /// The classes that the call names: that of an object path, of an object written, of an enumeration (the superclass of a
    /// class enumeration, nothing when it lists every class) or of a refresher target, and those of a WQL query.
    /// </summary>
    public IReadOnlyList<string> Classes => this switch
    {
        GetObject c => PathClasses(c.Path),
        DeleteInstance c => PathClasses(c.Path),
        ExecMethod c => PathClasses(c.Path),
        AddObjectToRefresher c => PathClasses(c.Path),
        CreateClassEnum c => PathClasses(c.Superclass),
        PutClass { ClassName: { } name } => [name],
        PutInstance { ClassName: { } name } => [name],
        AddTemplateToRefresher { ClassName: { } name } => [name],
        DeleteClass c => [c.ClassName],
        CreateInstanceEnum c => [c.ClassName],
        AddEnumToRefresher c => [c.ClassName],
        Indicate c => c.ObjectClasses,
        ExecQuery c => ObjectPath.QueryClasses(c.Query),
        ReconnectRefresher c => Distinct(c.Targets.Select(target => ObjectPath.PathClass(target.Path))),
        _ => [],
    };

    /// <summary>
    /// Whether the call only reads: logins, gets, enumerations, data queries and refreshers. Event subscriptions, writes and
    /// method calls do not.
    /// </summary>
    public bool IsReadOnly => this switch
    {
        ExecQuery c => !c.IsNotification,
        PutClass or DeleteClass or PutInstance or DeleteInstance or ExecMethod or QueryObjectSink
            or Backup or Restore or PauseServer => false,
        _ => true,
    };

    /// <summary>Reads the request stub of the operation <paramref name="opnum"/> of <paramref name="iid"/>.</summary>
    public static WmiCall Decode(Guid iid, ushort opnum, ReadOnlyMemory<byte> stub)
    {
        if (iid == WmiId.IidWbemRefreshingServices)
        {
            return DecodeRefreshing(opnum, stub) ?? new Other(iid, opnum);
        }

        if (iid == WmiId.IidWbemBackupRestore || iid == WmiId.IidWbemBackupRestoreEx)
        {
            return opnum switch
            {
                BackupRestoreOpnum.Backup => new Backup(BackupFileRequest.Decode(stub, out _).File),
                BackupRestoreOpnum.Restore => new Restore(BackupFileRequest.Decode(stub, out _).File),
                BackupRestoreOpnum.Pause or BackupRestoreOpnum.Resume when iid == WmiId.IidWbemBackupRestoreEx =>
                    new PauseServer(opnum == BackupRestoreOpnum.Pause),
                _ => new Other(iid, opnum),
            };
        }

        if (iid == WmiId.IidWbemObjectSink && opnum == ObjectSinkOpnum.Indicate)
        {
            return new Indicate(Distinct(IndicateRequest.Decode(stub, out _).Objects.Select(ClassObject.ClassName)));
        }

        if (iid == WmiId.IidWbemLevel1Login && opnum == Level1LoginOpnum.NtlmLogin)
        {
            Orpc.DecodeRequest(stub, out var login);
            return new Login(login.ReadValue(Unique(WideString)) ?? "");
        }

        return iid == WmiId.IidWbemServices ? DecodeServices(opnum, stub) : new Other(iid, opnum);
    }

    /// <summary>
    /// The context that a call carries: null for a call without one, or of an operation that takes none. Read for
    /// <c>NTLMLogin</c>, the operations of <c>IWbemServices</c> that <see cref="Decode"/> reads, and the additions to a
    /// refresher.
    /// </summary>
    public static WbemContext? DecodeContext(Guid iid, ushort opnum, ReadOnlyMemory<byte> stub)
    {
        NdrDecoder d;
        if (iid == WmiId.IidWbemLevel1Login && opnum == Level1LoginOpnum.NtlmLogin)
        {
            Orpc.DecodeRequest(stub, out d);
            _ = d.ReadValue(Unique(WideString));
            _ = d.ReadValue(Unique(WideString));
        }
        else if (iid == WmiId.IidWbemRefreshingServices
            && opnum is RefreshingServicesOpnum.AddObjectToRefresher
                or RefreshingServicesOpnum.AddObjectToRefresherByTemplate
                or RefreshingServicesOpnum.AddEnumToRefresher)
        {
            Orpc.DecodeRequest(stub, out d);
            _ = RefresherId.Read(d);
            if (opnum == RefreshingServicesOpnum.AddObjectToRefresherByTemplate)
            {
                _ = d.ReadInterface();
            }
            else
            {
                _ = d.ReadValue(WideString);
            }
        }
        else if (iid == WmiId.IidWbemServices
            && opnum is ServicesOpnum.OpenNamespace
                or (>= ServicesOpnum.GetObject and <= ServicesOpnum.ExecMethodAsync))
        {
            Orpc.DecodeRequest(stub, out d);
            if (opnum is ServicesOpnum.PutClass or ServicesOpnum.PutClassAsync
                or ServicesOpnum.PutInstance or ServicesOpnum.PutInstanceAsync)
            {
                _ = d.ReadInterface();
            }
            else
            {
                _ = Bstr.Read(d);
                if (opnum >= ServicesOpnum.ExecQuery)
                {
                    _ = Bstr.Read(d);
                }
            }
        }
        else
        {
            return null;
        }

        _ = d.ReadInt32();
        return d.ReadContext();
    }

    private static WmiCall DecodeServices(ushort opnum, ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeRequest(stub, out var d);

        // Each asynchronous operation has the parameters of its synchronous form, up to the context.
        switch (opnum)
        {
            case ServicesOpnum.OpenNamespace:
                return new OpenNamespace(d.ReadText());
            case ServicesOpnum.QueryObjectSink:
                return new QueryObjectSink();
            case ServicesOpnum.GetObject or ServicesOpnum.GetObjectAsync:
                return new GetObject(d.ReadText());
            case ServicesOpnum.PutClass or ServicesOpnum.PutClassAsync:
                return new PutClass(ObjectClass(d));
            case ServicesOpnum.DeleteClass or ServicesOpnum.DeleteClassAsync:
                return new DeleteClass(d.ReadText());
            case ServicesOpnum.CreateClassEnum or ServicesOpnum.CreateClassEnumAsync:
                return new CreateClassEnum(d.ReadText());
            case ServicesOpnum.PutInstance or ServicesOpnum.PutInstanceAsync:
                return new PutInstance(ObjectClass(d));
            case ServicesOpnum.DeleteInstance or ServicesOpnum.DeleteInstanceAsync:
                return new DeleteInstance(d.ReadText());
            case ServicesOpnum.CreateInstanceEnum or ServicesOpnum.CreateInstanceEnumAsync:
                return new CreateInstanceEnum(d.ReadText());
            case >= ServicesOpnum.ExecQuery and <= ServicesOpnum.ExecNotificationQueryAsync:
                var language = d.ReadText();
                return new ExecQuery(language, d.ReadText(), opnum >= ServicesOpnum.ExecNotificationQuery);
            case ServicesOpnum.ExecMethod or ServicesOpnum.ExecMethodAsync:
                var path = d.ReadText();
                return new ExecMethod(path, d.ReadText(), MethodArguments(d));
            default:
                return new Other(WmiId.IidWbemServices, opnum);
        }
    }

    private static WmiCall? DecodeRefreshing(ushort opnum, ReadOnlyMemory<byte> stub)
    {
        if (opnum is not (RefreshingServicesOpnum.AddObjectToRefresher
            or RefreshingServicesOpnum.AddObjectToRefresherByTemplate
            or RefreshingServicesOpnum.AddEnumToRefresher
            or RefreshingServicesOpnum.ReconnectRemoteRefresher))
        {
            return null;
        }

        if (opnum == RefreshingServicesOpnum.ReconnectRemoteRefresher)
        {
            return new ReconnectRefresher(
                [.. ReconnectRequest.Decode(stub, out _).Objects.Select(o => new RefreshTarget(o.IsEnumeration, o.Path ?? ""))]);
        }

        Orpc.DecodeRequest(stub, out var d);
        _ = RefresherId.Read(d);
        return opnum switch
        {
            RefreshingServicesOpnum.AddObjectToRefresher => new AddObjectToRefresher(d.ReadValue(WideString)),
            RefreshingServicesOpnum.AddEnumToRefresher => new AddEnumToRefresher(d.ReadValue(WideString)),
            _ => new AddTemplateToRefresher(ObjectClass(d)),
        };
    }

    /// <summary>The input parameters of a method, which follow the flags and the context, or null when they cannot be read.</summary>
    private static MethodArgument[]? MethodArguments(NdrDecoder decoder)
    {
        try
        {
            _ = decoder.ReadInt32();
            _ = decoder.ReadContext();
            if (decoder.ReadObject() is not { } unit)
            {
                return [];
            }

            return unit.Object.AsInstance() is { } instance
                ? [.. instance.Properties().Where(p => p.Value is not null).Select(p => new MethodArgument(p.Name, p.Value!))]
                : null;
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    /// <summary>The class of the object of a request, or null when it cannot be read.</summary>
    private static string? ObjectClass(NdrDecoder decoder)
    {
        try
        {
            return decoder.ReadObject() is { } unit ? ClassObject.ClassName(unit) : null;
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    private static string[] PathClasses(string path) => ObjectPath.PathClass(path) is { } name ? [name] : [];

    private static string[] Distinct(IEnumerable<string?> names) =>
        [.. names.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>A login to a namespace, such as <c>//./root/cimv2</c>.</summary>
    public sealed record Login(string Namespace) : WmiCall;

    /// <summary>A namespace relative to the current one.</summary>
    public sealed record OpenNamespace(string Namespace) : WmiCall;

    /// <summary>The object at a path, or a class.</summary>
    public sealed record GetObject(string Path) : WmiCall;

    /// <param name="ClassName">The class written; null when the object could not be read.</param>
    public sealed record PutClass(string? ClassName) : WmiCall;

    public sealed record DeleteClass(string ClassName) : WmiCall;

    /// <summary>The subclasses of a class, or every class for an empty name.</summary>
    public sealed record CreateClassEnum(string Superclass) : WmiCall;

    /// <param name="ClassName">The class of the instance written; null when it could not be read.</param>
    public sealed record PutInstance(string? ClassName) : WmiCall;

    public sealed record DeleteInstance(string Path) : WmiCall;

    public sealed record CreateInstanceEnum(string ClassName) : WmiCall;

    /// <param name="Language">The query language, <c>WQL</c>.</param>
    /// <param name="Query">The query.</param>
    /// <param name="IsNotification">Whether it subscribes to events.</param>
    public sealed record ExecQuery(string Language, string Query, bool IsNotification) : WmiCall;

    /// <summary>A method of the object or class at a path.</summary>
    /// <param name="Path">The path.</param>
    /// <param name="Method">The method.</param>
    /// <param name="Arguments">The input parameters that have a value; null when they could not be read.</param>
    public sealed record ExecMethod(string Path, string Method, IReadOnlyList<MethodArgument>? Arguments) : WmiCall;

    public sealed record AddObjectToRefresher(string Path) : WmiCall;

    /// <param name="ClassName">The class of the template; null when it could not be read.</param>
    public sealed record AddTemplateToRefresher(string? ClassName) : WmiCall;

    /// <summary>The instances of a class.</summary>
    public sealed record AddEnumToRefresher(string ClassName) : WmiCall;

    /// <summary>Objects and enumerations added back to a refresher.</summary>
    public sealed record ReconnectRefresher(IReadOnlyList<RefreshTarget> Targets) : WmiCall;

    /// <summary>A sink of the server, through which the client raises events.</summary>
    public sealed record QueryObjectSink : WmiCall;

    /// <summary>The CIM database written to a file on the server.</summary>
    public sealed record Backup(string File) : WmiCall;

    /// <summary>The CIM database replaced from a file on the server.</summary>
    public sealed record Restore(string File) : WmiCall;

    /// <param name="IsPause">Whether the server pauses, or resumes.</param>
    public sealed record PauseServer(bool IsPause) : WmiCall;

    /// <summary>
    /// The classes of the objects delivered to a sink, each once. It counts as read-only: what lets a client raise events,
    /// <see cref="QueryObjectSink"/>, does not, and the results of an asynchronous call reach the client this way.
    /// </summary>
    public sealed record Indicate(IReadOnlyList<string> ObjectClasses) : WmiCall;

    /// <summary>Any other call, which names no new target.</summary>
    public sealed record Other(Guid Interface, ushort Opnum) : WmiCall;
}
