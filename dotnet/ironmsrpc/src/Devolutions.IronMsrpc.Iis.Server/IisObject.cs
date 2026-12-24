using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Iis.Server;

/// <summary>What an <see cref="IisObject"/> is.</summary>
internal abstract record IisTarget(Guid Iid)
{
    public sealed record Manager() : IisTarget(AppHostId.IidAdminManager);

    public sealed record Element(IisNode Node) : IisTarget(AppHostId.IidElement);

    public sealed record Items(IisNode Node, List<IisNode> List) : IisTarget(AppHostId.IidElementCollection);

    public sealed record Children(IisNode Node) : IisTarget(AppHostId.IidChildElementCollection);

    public sealed record Properties(IisNode Node) : IisTarget(AppHostId.IidPropertyCollection);

    public sealed record Property(IisSetting Setting) : IisTarget(AppHostId.IidProperty);

    public sealed record Methods(IisNode Node) : IisTarget(AppHostId.IidMethodCollection);

    public sealed record Method(IisNode Node, string Name) : IisTarget(AppHostId.IidMethod);

    public sealed record Instance(IisNode Node, string Name) : IisTarget(AppHostId.IidMethodInstance);
}

/// <summary>An object of a manager, on one of the interfaces of MC-IISA.</summary>
internal sealed class IisObject(IisManager manager, IisTarget target) : IDcomObject
{
    private static readonly NdrType<MInterfacePointer?> PointerNdr = Unique(MInterfacePointer.Ndr);

    /// <summary>
    /// The object resolver of the server. As Windows does, it takes for its own only the objects that come with it.
    /// </summary>
    private static readonly DualStringArray Resolver =
        new() { StringBindings = [new StringBinding(TowerId.Tcp, "server")] };

    /// <summary>What a method returns besides its HRESULT.</summary>
    private enum Result
    {
        None,
        Count,
        Text,
        Value,
        Object,
    }

    public ValueTask CallAsync(
        RpcCall call, NdrDecoder parameters, NdrEncoder results, CancellationToken cancellationToken)
    {
        var kind = ResultOf(call.Opnum);
        object? result = null;
        var status = HResult.Ok;
        lock (manager.Store.Lock)
        {
            try
            {
                result = Run(call.Opnum, parameters);
            }
            catch (RpcException e) when (e.Error == RpcError.Status && e.Status is { } failure)
            {
                // The results still travel, empty.
                status = failure;
            }

            switch (kind)
            {
                case Result.Count:
                    results.WriteValue(U32, (uint)(int)(result ?? 0));
                    break;
                case Result.Text:
                    Bstr.Write(results, (string?)result ?? "");
                    break;
                case Result.Value:
                    ((AppHostValue)(result ?? default(AppHostValue))).Write(results);
                    break;
                case Result.Object:
                    results.WriteValue(PointerNdr, result is IisTarget made ? Export(made) : null);
                    break;
            }
        }

        results.WriteValue(U32, status);
        return ValueTask.CompletedTask;
    }

    private static RpcException Failed(uint hresult) => new(RpcError.Status, "the call failed", hresult);

    private static RpcException NoSuchOperation() => RpcException.Fault("the call", RpcStatus.NcaSOpRngError);

    /// <summary>The place that an index of a list means: a number, or a name.</summary>
    private static int Place(AppHostValue index, int count, IEnumerable<string>? names = null)
    {
        var place = index.Content is string name
            ? (names ?? []).ToList().FindIndex(known => known.Equals(name, StringComparison.OrdinalIgnoreCase))
            : index.Integer ?? -1;
        return place >= 0 && place < count ? (int)place : throw Failed(AppHostError.InvalidIndex);
    }

    private Result ResultOf(ushort opnum) => (target, opnum) switch
    {
        (IisTarget.Manager, Opnum.ManagerGetAdminSection) => Result.Object,
        (IisTarget.Manager, Opnum.ManagerGetMetadata) => Result.Value,
        (IisTarget.Manager, Opnum.ManagerGetCommitPath) => Result.Text,
        (IisTarget.Element, Opnum.ElementName) => Result.Text,
        (IisTarget.Element, Opnum.ElementClear) => Result.None,
        (IisTarget.Element, _) => Result.Object,
        (IisTarget.Property, Opnum.PropertyName or Opnum.PropertyStringValue) => Result.Text,
        (IisTarget.Property, Opnum.PropertyGetValue or Opnum.PropertyGetMetadata) => Result.Value,
        (IisTarget.Method, Opnum.MethodName) => Result.Text,
        (IisTarget.Method, _) => Result.Object,
        (IisTarget.Instance, Opnum.InstanceExecute) => Result.None,
        (IisTarget.Instance, _) => Result.Object,
        (IisTarget.Items, Opnum.CollectionCreateNewElement) => Result.Object,
        (IisTarget.Items or IisTarget.Children or IisTarget.Properties or IisTarget.Methods, Opnum.Count) => Result.Count,
        (IisTarget.Items or IisTarget.Children or IisTarget.Properties or IisTarget.Methods, Opnum.Item) => Result.Object,
        _ => Result.None,
    };

    private object? Run(ushort opnum, NdrDecoder parameters)
    {
        switch (target, opnum)
        {
            case (IisTarget.Manager, _):
                return RunManager(opnum, parameters);
            case (IisTarget.Element(var node), _):
                return RunElement(node, opnum, parameters);
            case (IisTarget.Items(var node, var items), _):
                return RunItems(node, items, opnum, parameters);
            case (IisTarget.Property(var setting), _):
                return RunProperty(setting, opnum, parameters);
            case (IisTarget.Children(var node), Opnum.Count):
                return node.Children.Count;
            case (IisTarget.Children(var node), Opnum.Item):
                return new IisTarget.Element(node.Children[Place(
                    AppHostValue.Read(parameters), node.Children.Count, node.Children.Select(child => child.Name))]);
            case (IisTarget.Properties(var node), Opnum.Count):
                return node.Settings.Count;
            case (IisTarget.Properties(var node), Opnum.Item):
                return new IisTarget.Property(node.Settings[Place(
                    AppHostValue.Read(parameters), node.Settings.Count, node.Settings.Select(s => s.Name))]);
            case (IisTarget.Methods(var node), Opnum.Count):
                return node.Methods.Count;
            case (IisTarget.Methods(var node), Opnum.Item):
                return new IisTarget.Method(
                    node, node.Methods[Place(AppHostValue.Read(parameters), node.Methods.Count, node.Methods)]);
            case (IisTarget.Method(_, var name), Opnum.MethodName):
                return name;
            case (IisTarget.Method(var node, var name), Opnum.MethodCreateInstance):
                return new IisTarget.Instance(node, name);
            case (IisTarget.Instance, Opnum.InstanceInput or Opnum.InstanceOutput):
                // These methods have no parameters.
                return null;
            case (IisTarget.Instance(var node, var method), Opnum.InstanceExecute):
                Execute(node, method);
                return null;
            default:
                throw NoSuchOperation();
        }
    }

    private object? RunManager(ushort opnum, NdrDecoder parameters)
    {
        switch (opnum)
        {
            case Opnum.ManagerGetAdminSection:
                var section = Bstr.Read(parameters);
                var node = manager.GetSection(section, Bstr.Read(parameters));
                return new IisTarget.Element(node ?? throw Failed(AppHostError.FileNotFound));
            case Opnum.ManagerGetMetadata:
                return Bstr.Read(parameters) == "availableSections"
                    ? (AppHostValue)string.Join(",", manager.Store.SectionNames())
                    : throw Failed(AppHostError.NotSupported);
            case Opnum.ManagerCommitChanges when manager.IsWritable:
                manager.Commit();
                return null;
            case Opnum.ManagerGetCommitPath when manager.IsWritable:
                return manager.CommitPath;
            case Opnum.ManagerSetCommitPath when manager.IsWritable:
                var path = Bstr.Read(parameters);
                manager.CommitPath = manager.IsChanged ? throw Failed(AppHostError.FileCheckedOut) : path;
                return null;
            default:
                throw NoSuchOperation();
        }
    }

    private object? RunElement(IisNode node, ushort opnum, NdrDecoder parameters)
    {
        switch (opnum)
        {
            case Opnum.ElementName:
                return node.Name;
            case Opnum.ElementCollection:
                return node.ItemList is { } items ? new IisTarget.Items(node, items) : null;
            case Opnum.ElementProperties:
                return new IisTarget.Properties(node);
            case Opnum.ElementChildElements:
                return new IisTarget.Children(node);
            case Opnum.ElementMethods:
                return new IisTarget.Methods(node);
            case Opnum.ElementGetElementByName:
                return new IisTarget.Element(
                    node.GetChild(Bstr.Read(parameters)) ?? throw Failed(AppHostError.InvalidIndex));
            case Opnum.ElementGetPropertyByName:
                var name = Bstr.Read(parameters);
                return new IisTarget.Property(
                    node.Settings.Find(setting => setting.Name == name) ?? throw Failed(AppHostError.InvalidIndex));
            case Opnum.ElementClear:
                Change();
                node.Settings.ForEach(setting => setting.Reset());
                return null;
            default:
                throw NoSuchOperation();
        }
    }

    private object? RunItems(IisNode node, List<IisNode> items, ushort opnum, NdrDecoder parameters)
    {
        switch (opnum)
        {
            case Opnum.Count:
                return items.Count;
            case Opnum.Item:
                return new IisTarget.Element(items[Place(AppHostValue.Read(parameters), items.Count)]);
            case Opnum.CollectionAddElement:
                var pointer = parameters.ReadValue(PointerNdr);
                var position = parameters.ReadValue(I32);
                Change();
                var reference = pointer?.ToObjRef();
                if (reference is not null
                    && reference.ResolverAddress?.StringBindings.SequenceEqual(Resolver.StringBindings) != true)
                {
                    throw RpcException.Fault("the call", RpcStatus.RpcSServerUnavailable);
                }

                var element = reference?.Reference is { } std ? manager.Store.FindElement(std.Oid) : null;
                if (element is null)
                {
                    throw Failed(AppHostError.InvalidParameter);
                }

                if (items.Exists(item => item.Key.Equals(element.Key, StringComparison.OrdinalIgnoreCase)))
                {
                    throw Failed(AppHostError.AlreadyExists);
                }

                if (position > items.Count)
                {
                    throw Failed(AppHostError.InvalidIndex);
                }

                items.Insert(position < 0 ? items.Count : position, element);
                return null;
            case Opnum.CollectionDeleteElement:
                var index = AppHostValue.Read(parameters);
                Change();
                items.RemoveAt(Place(index, items.Count));
                return null;
            case Opnum.CollectionClear:
                Change();
                items.Clear();
                return null;
            case Opnum.CollectionCreateNewElement:
                var name = Bstr.Read(parameters);
                var template = node.Templates.Find(known => name.Length == 0 || known.Name == name);
                return new IisTarget.Element(template?.Clone() ?? throw Failed(AppHostError.InvalidParameter));
            default:
                throw NoSuchOperation();
        }
    }

    private object? RunProperty(IisSetting setting, ushort opnum, NdrDecoder parameters)
    {
        switch (opnum)
        {
            case Opnum.PropertyName:
                return setting.Name;
            case Opnum.PropertyGetValue:
                return setting.Value;
            case Opnum.PropertyStringValue:
                return setting.Text;
            case Opnum.PropertySetValue:
                var value = AppHostValue.Read(parameters);
                Change();
                setting.Accept(value);
                return null;
            case Opnum.PropertyClear:
                Change();
                setting.Reset();
                return null;
            case Opnum.PropertyGetMetadata:
                return Bstr.Read(parameters) switch
                {
                    "isDefaultValue" => (AppHostValue)setting.IsDefault,
                    "isPropertyEncrypted" => (AppHostValue)(setting.Name == "password"),
                    _ => throw Failed(AppHostError.NotSupported),
                };
            default:
                throw NoSuchOperation();
        }
    }

    /// <summary>Runs a method of an application pool or a site.</summary>
    private void Execute(IisNode node, string method)
    {
        var state = node.Settings.Find(setting => setting.Name == "state")?.Text;
        switch (method, state)
        {
            case ("Start", "Started"):
                throw Failed(AppHostError.AlreadyRunning);
            case ("Stop" or "Recycle", "Stopped"):
                throw Failed(AppHostError.NotActive);
        }

        manager.Store.Ran(method, node, method switch { "Start" => "Started", "Stop" => "Stopped", _ => null });
    }

    private void Change()
    {
        if (!manager.IsWritable)
        {
            throw Failed(AppHostError.LockViolation);
        }

        manager.IsChanged = true;
    }

    /// <summary>Exports a new object of this manager.</summary>
    private MInterfacePointer Export(IisTarget made)
    {
        var reference = manager.Server.Export(new IisObject(manager, made), [made.Iid], made.Iid).Reference!;
        if (made is IisTarget.Element(var node))
        {
            manager.Store.Know(reference.Oid, node);
        }

        return new(new ObjRef.Standard(made.Iid, reference, Resolver));
    }
}
