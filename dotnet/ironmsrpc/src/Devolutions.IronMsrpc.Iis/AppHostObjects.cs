using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Iis;

/// <summary>An object of the configuration of a server. Disposing it releases it.</summary>
public abstract class AppHostObject : IAsyncDisposable
{
    /// <summary>The most items that a list may have: a server could otherwise go on for ever.</summary>
    private const uint MaximumCount = 1 << 20;

    private protected AppHostObject(ComObject reference) => Reference = reference;

    /// <summary>The interface pointer.</summary>
    public ComObject Reference { get; }

    public ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        return Reference.DisposeAsync();
    }

    /// <summary>Calls a method: writes its parameters, reads its results, then checks its HRESULT.</summary>
    private protected static Task<T> CallAsync<T>(
        ComObject target,
        string operation,
        ushort opnum,
        Action<NdrEncoder>? encode,
        Func<NdrDecoder, T> decode,
        CancellationToken cancellationToken) => target.CallAsync(
            opnum,
            encode ?? (_ => { }),
            decoder =>
            {
                var result = decode(decoder);
                HResult.ThrowIfFailed(operation, decoder.ReadValue(U32));
                return result;
            },
            cancellationToken);

    private protected static Task CallAsync(
        ComObject target,
        string operation,
        ushort opnum,
        Action<NdrEncoder>? encode,
        CancellationToken cancellationToken) =>
        CallAsync(target, operation, opnum, encode, _ => true, cancellationToken);

    /// <summary>Calls a method whose result is an object, or null.</summary>
    private protected static async Task<ComObject?> FindObjectAsync(
        ComObject target,
        string operation,
        ushort opnum,
        Action<NdrEncoder>? encode,
        CancellationToken cancellationToken)
    {
        var pointer = await CallAsync(
            target, operation, opnum, encode, d => d.ReadValue(PointerNdr), cancellationToken).ConfigureAwait(false);
        return pointer is null
            ? null
            : await target.UnmarshalAsync(pointer.ToObjRef(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Calls a method whose result is an object.</summary>
    private protected static async Task<ComObject> GetObjectAsync(
        ComObject target,
        string operation,
        ushort opnum,
        Action<NdrEncoder>? encode,
        CancellationToken cancellationToken) =>
        await FindObjectAsync(target, operation, opnum, encode, cancellationToken).ConfigureAwait(false)
        ?? throw new IronMeta.Core.WireFormatException($"{operation} returned no object");

    private protected static async Task<uint> CountAsync(
        ComObject list, string operation, CancellationToken cancellationToken)
    {
        var count = await CallAsync(list, operation, Opnum.Count, null, d => d.ReadValue(U32), cancellationToken)
            .ConfigureAwait(false);
        return count <= MaximumCount
            ? count
            : throw new IronMeta.Core.WireFormatException($"{operation}: {count} items");
    }

    private protected static Task<ComObject> GetItemAsync(
        ComObject list, string operation, AppHostValue index, CancellationToken cancellationToken) =>
        GetObjectAsync(list, operation, Opnum.Item, index.Write, cancellationToken);

    /// <summary>The items of the list that a method returns, without one if it returns none.</summary>
    private protected static async Task<IReadOnlyList<T>> ListAsync<T>(
        ComObject target,
        string operation,
        ushort opnum,
        Func<ComObject, T> create,
        CancellationToken cancellationToken)
        where T : AppHostObject
    {
        var list = await FindObjectAsync(target, operation, opnum, null, cancellationToken).ConfigureAwait(false);
        if (list is null)
        {
            return [];
        }

        await using (list.ConfigureAwait(false))
        {
            return await ListItemsAsync(list, operation, create, cancellationToken).ConfigureAwait(false);
        }
    }

    private protected static async Task<IReadOnlyList<T>> ListItemsAsync<T>(
        ComObject list, string operation, Func<ComObject, T> create, CancellationToken cancellationToken)
        where T : AppHostObject
    {
        var items = new List<T>();
        try
        {
            var count = await CountAsync(list, operation, cancellationToken).ConfigureAwait(false);
            for (uint i = 0; i < count; i++)
            {
                items.Add(create(await GetItemAsync(list, operation, i, cancellationToken).ConfigureAwait(false)));
            }

            return items;
        }
        catch
        {
            await DisposeAllAsync(items).ConfigureAwait(false);
            throw;
        }
    }

    internal static async Task DisposeAllAsync(IEnumerable<AppHostObject> objects)
    {
        foreach (var item in objects)
        {
            await item.DisposeAsync().ConfigureAwait(false);
        }
    }

    private protected Task<string> ReadTextAsync(string operation, ushort opnum, CancellationToken cancellationToken) =>
        CallAsync(Reference, operation, opnum, null, Bstr.Read, cancellationToken);

    private protected Task<AppHostValue> GetMetadataAsync(
        ushort opnum, string name, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);
        return CallAsync(
            Reference, "GetMetadata", opnum, e => Bstr.Write(e, name), AppHostValue.Read, cancellationToken);
    }

    private protected Task SetMetadataAsync(
        ushort opnum, string name, AppHostValue value, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);
        return CallAsync(
            Reference,
            "SetMetadata",
            opnum,
            e =>
            {
                Bstr.Write(e, name);
                value.Write(e);
            },
            cancellationToken);
    }

    private protected static readonly NdrType<MInterfacePointer?> PointerNdr = Unique(MInterfacePointer.Ndr);
}

/// <summary>
/// <c>IAppHostAdminManager</c>, or <c>IAppHostWritableAdminManager</c>: the configuration of a server.
/// </summary>
public sealed class AppHostManager : AppHostObject
{
    private AppHostManager(ComObject reference)
        : base(reference)
    {
    }

    /// <summary>A manager that reads, starts, stops and recycles, but changes no configuration.</summary>
    public static async Task<AppHostManager> OpenReadOnlyAsync(
        DcomClient dcom, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dcom);
        return new(await dcom.ActivateAsync(AppHostId.ClsidAdminManager, AppHostId.IidAdminManager, cancellationToken)
            .ConfigureAwait(false));
    }

    /// <summary>
    /// A manager that also changes the configuration, once <see cref="CommitChangesAsync"/> is called.
    /// </summary>
    public static async Task<AppHostManager> OpenWritableAsync(
        DcomClient dcom, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dcom);
        return new(await dcom.ActivateAsync(
            AppHostId.ClsidWritableAdminManager, AppHostId.IidWritableAdminManager, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// A section, such as <c>system.webServer/defaultDocument</c>, as it applies at <paramref name="path"/>, such as
    /// <see cref="AppHostPath.Server"/>.
    /// </summary>
    public async Task<AppHostElement> GetSectionAsync(
        string section, string path = AppHostPath.Server, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(section);
        ArgumentNullException.ThrowIfNull(path);
        return new(await GetObjectAsync(
            Reference,
            "GetAdminSection",
            Opnum.ManagerGetAdminSection,
            e =>
            {
                Bstr.Write(e, section);
                Bstr.Write(e, path);
            },
            cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Metadata of the manager, such as <c>availableSections</c>.</summary>
    public Task<AppHostValue> GetMetadataAsync(string name, CancellationToken cancellationToken = default) =>
        GetMetadataAsync(Opnum.ManagerGetMetadata, name, cancellationToken);

    public Task SetMetadataAsync(string name, AppHostValue value, CancellationToken cancellationToken = default) =>
        SetMetadataAsync(Opnum.ManagerSetMetadata, name, value, cancellationToken);

    /// <summary>The configuration path that changes are written to.</summary>
    public Task<string> GetCommitPathAsync(CancellationToken cancellationToken = default)
    {
        CheckWritable();
        return ReadTextAsync("CommitPath", Opnum.ManagerGetCommitPath, cancellationToken);
    }

    /// <summary>Sets the configuration path that changes are written to, which is refused while there are changes.</summary>
    public Task SetCommitPathAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        CheckWritable();
        return CallAsync(
            Reference, "CommitPath", Opnum.ManagerSetCommitPath, e => Bstr.Write(e, path), cancellationToken);
    }

    /// <summary>Writes the changes made to the sections of this manager.</summary>
    public Task CommitChangesAsync(CancellationToken cancellationToken = default)
    {
        CheckWritable();
        return CallAsync(Reference, "CommitChanges", Opnum.ManagerCommitChanges, null, cancellationToken);
    }

    private void CheckWritable()
    {
        if (Reference.Iid != AppHostId.IidWritableAdminManager)
        {
            throw new InvalidOperationException("the manager is read-only");
        }
    }
}

/// <summary>
/// <c>IAppHostElement</c>: a section, or an element of one, with its properties, child elements, collection and methods.
/// </summary>
public sealed class AppHostElement : AppHostObject
{
    internal AppHostElement(ComObject reference, DualStringArray? resolver = null)
        : base(reference) => Resolver = resolver;

    /// <summary>
    /// The address of the server's object resolver, for the reference that <see cref="AppHostElementCollection.AddAsync"/>
    /// sends.
    /// </summary>
    internal DualStringArray? Resolver { get; }

    public Task<string> GetNameAsync(CancellationToken cancellationToken = default) =>
        ReadTextAsync("Name", Opnum.ElementName, cancellationToken);

    /// <summary>A property.</summary>
    public async Task<AppHostProperty> GetPropertyAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        return new(await GetObjectAsync(
            Reference,
            "GetPropertyByName",
            Opnum.ElementGetPropertyByName,
            e => Bstr.Write(e, name),
            cancellationToken).ConfigureAwait(false));
    }

    /// <summary>All properties, those that are not set included.</summary>
    public Task<IReadOnlyList<AppHostProperty>> GetPropertiesAsync(CancellationToken cancellationToken = default) =>
        ListAsync(Reference, "Properties", Opnum.ElementProperties, o => new AppHostProperty(o), cancellationToken);

    /// <summary>A child element.</summary>
    public async Task<AppHostElement> GetElementAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        return new(await GetObjectAsync(
            Reference,
            "GetElementByName",
            Opnum.ElementGetElementByName,
            e => Bstr.Write(e, name),
            cancellationToken).ConfigureAwait(false));
    }

    /// <summary>The child elements. The items of <see cref="GetCollectionAsync"/> are not among them.</summary>
    public Task<IReadOnlyList<AppHostElement>> GetChildElementsAsync(CancellationToken cancellationToken = default) =>
        ListAsync(
            Reference, "ChildElements", Opnum.ElementChildElements, o => new AppHostElement(o), cancellationToken);

    /// <summary>The collection of the element, or null if it has none.</summary>
    public async Task<AppHostElementCollection?> GetCollectionAsync(CancellationToken cancellationToken = default)
    {
        var list = await FindObjectAsync(
            Reference, "Collection", Opnum.ElementCollection, null, cancellationToken).ConfigureAwait(false);
        return list is null ? null : new AppHostElementCollection(list);
    }

    /// <summary>Metadata, such as <c>isLocked</c> or <c>deepestPathSet</c>.</summary>
    public Task<AppHostValue> GetMetadataAsync(string name, CancellationToken cancellationToken = default) =>
        GetMetadataAsync(Opnum.ElementGetMetadata, name, cancellationToken);

    public Task SetMetadataAsync(string name, AppHostValue value, CancellationToken cancellationToken = default) =>
        SetMetadataAsync(Opnum.ElementSetMetadata, name, value, cancellationToken);

    /// <summary>Removes what the commit path sets in this element.</summary>
    public Task ClearAsync(CancellationToken cancellationToken = default) =>
        CallAsync(Reference, "Clear", Opnum.ElementClear, null, cancellationToken);

    /// <summary>A method, such as <c>Recycle</c> of an application pool.</summary>
    public async Task<AppHostMethod> GetMethodAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        var list = await GetObjectAsync(Reference, "Methods", Opnum.ElementMethods, null, cancellationToken)
            .ConfigureAwait(false);
        await using (list.ConfigureAwait(false))
        {
            return new(await GetItemAsync(list, "Methods", name, cancellationToken).ConfigureAwait(false));
        }
    }

    /// <summary>The methods.</summary>
    public Task<IReadOnlyList<AppHostMethod>> GetMethodsAsync(CancellationToken cancellationToken = default) =>
        ListAsync(Reference, "Methods", Opnum.ElementMethods, o => new AppHostMethod(o), cancellationToken);
}

/// <summary><c>IAppHostElementCollection</c>: elements of one kind that are added and deleted.</summary>
public sealed class AppHostElementCollection : AppHostObject
{
    internal AppHostElementCollection(ComObject reference)
        : base(reference)
    {
    }

    public Task<uint> GetCountAsync(CancellationToken cancellationToken = default) =>
        CountAsync(Reference, "Collection", cancellationToken);

    public async Task<AppHostElement> GetItemAsync(uint index, CancellationToken cancellationToken = default) =>
        new(await GetItemAsync(Reference, "Item", index, cancellationToken).ConfigureAwait(false));

    public Task<IReadOnlyList<AppHostElement>> GetItemsAsync(CancellationToken cancellationToken = default) =>
        ListItemsAsync(Reference, "Collection", o => new AppHostElement(o), cancellationToken);

    /// <summary>A new element, which is in the collection once <see cref="AddAsync"/> is called.</summary>
    /// <param name="name">
    /// That of the collection's elements, such as <c>add</c>, <c>site</c> or <c>virtualDirectory</c>.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<AppHostElement> CreateAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        var pointer = await CallAsync(
            Reference,
            "CreateNewElement",
            Opnum.CollectionCreateNewElement,
            e => Bstr.Write(e, name),
            d => d.ReadValue(PointerNdr),
            cancellationToken).ConfigureAwait(false)
            ?? throw new IronMeta.Core.WireFormatException("CreateNewElement returned no object");
        var reference = pointer.ToObjRef();
        return new(
            await Reference.UnmarshalAsync(reference, cancellationToken).ConfigureAwait(false),
            reference.ResolverAddress);
    }

    /// <summary>
    /// Adds an element of <see cref="CreateAsync"/>, before the one at <paramref name="position"/>, or last.
    /// </summary>
    public async Task AddAsync(
        AppHostElement element, int? position = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(element);
        ArgumentOutOfRangeException.ThrowIfNegative(position ?? 0);

        if (element.Resolver is not { } resolver)
        {
            throw new ArgumentException("only an element that CreateAsync returned can be added", nameof(element));
        }

        // The server takes the references that the pointer carries: they are not those of the element, and not released here. It knows
        // its own objects by the address of its resolver.
        var lent = await element.Reference.QueryInterfaceAsync(AppHostId.IidElement, cancellationToken)
            .ConfigureAwait(false);
        var pointer = new MInterfacePointer(new ObjRef.Standard(AppHostId.IidElement, lent.Reference, resolver));
        await CallAsync(
            Reference,
            "AddElement",
            Opnum.CollectionAddElement,
            e =>
            {
                e.WriteValue(PointerNdr, pointer);
                e.WriteValue(I32, position ?? -1);
            },
            cancellationToken).ConfigureAwait(false);
    }

    public Task DeleteAsync(uint index, CancellationToken cancellationToken = default) => CallAsync(
        Reference,
        "DeleteElement",
        Opnum.CollectionDeleteElement,
        e => ((AppHostValue)index).Write(e),
        cancellationToken);

    public Task ClearAsync(CancellationToken cancellationToken = default) =>
        CallAsync(Reference, "Clear", Opnum.CollectionClear, null, cancellationToken);
}

/// <summary><c>IAppHostProperty</c>.</summary>
public sealed class AppHostProperty : AppHostObject
{
    internal AppHostProperty(ComObject reference)
        : base(reference)
    {
    }

    public Task<string> GetNameAsync(CancellationToken cancellationToken = default) =>
        ReadTextAsync("Name", Opnum.PropertyName, cancellationToken);

    /// <summary>The value. An encrypted property, such as a password, comes in clear.</summary>
    public Task<AppHostValue> GetValueAsync(CancellationToken cancellationToken = default) =>
        CallAsync(Reference, "Value", Opnum.PropertyGetValue, null, AppHostValue.Read, cancellationToken);

    /// <summary>The value as text, with the names of the schema for an enumeration.</summary>
    public Task<string> GetStringValueAsync(CancellationToken cancellationToken = default) =>
        ReadTextAsync("StringValue", Opnum.PropertyStringValue, cancellationToken);

    /// <summary>Sets the value. The server also takes the name of a value of an enumeration.</summary>
    public Task SetValueAsync(AppHostValue value, CancellationToken cancellationToken = default) =>
        CallAsync(Reference, "Value", Opnum.PropertySetValue, value.Write, cancellationToken);

    /// <summary>Goes back to the inherited or default value.</summary>
    public Task ClearAsync(CancellationToken cancellationToken = default) =>
        CallAsync(Reference, "Clear", Opnum.PropertyClear, null, cancellationToken);

    /// <summary>Metadata, such as <c>isDefaultValue</c> or <c>isPropertyEncrypted</c>.</summary>
    public Task<AppHostValue> GetMetadataAsync(string name, CancellationToken cancellationToken = default) =>
        GetMetadataAsync(Opnum.PropertyGetMetadata, name, cancellationToken);

    public Task SetMetadataAsync(string name, AppHostValue value, CancellationToken cancellationToken = default) =>
        SetMetadataAsync(Opnum.PropertySetMetadata, name, value, cancellationToken);
}

/// <summary>
/// <c>IAppHostMethod</c>: a method of an element, which the server runs at once, without a commit.
/// </summary>
public sealed class AppHostMethod : AppHostObject
{
    internal AppHostMethod(ComObject reference)
        : base(reference)
    {
    }

    public Task<string> GetNameAsync(CancellationToken cancellationToken = default) =>
        ReadTextAsync("Name", Opnum.MethodName, cancellationToken);

    /// <summary>Runs the method, and returns its output element, or null without one.</summary>
    /// <param name="inputs">The properties of its input element.</param>
    /// <param name="cancellationToken">Cancels the calls; the server may go on with the method.</param>
    public async Task<AppHostElement?> ExecuteAsync(
        IReadOnlyDictionary<string, AppHostValue>? inputs = null, CancellationToken cancellationToken = default)
    {
        var instance = await GetObjectAsync(
            Reference, "CreateInstance", Opnum.MethodCreateInstance, null, cancellationToken).ConfigureAwait(false);
        await using (instance.ConfigureAwait(false))
        {
            if (inputs is { Count: > 0 })
            {
                var input = new AppHostElement(await GetObjectAsync(
                    instance, "Input", Opnum.InstanceInput, null, cancellationToken).ConfigureAwait(false));
                await using (input.ConfigureAwait(false))
                {
                    foreach (var (name, value) in inputs)
                    {
                        var property = await input.GetPropertyAsync(name, cancellationToken).ConfigureAwait(false);
                        await using (property.ConfigureAwait(false))
                        {
                            await property.SetValueAsync(value, cancellationToken).ConfigureAwait(false);
                        }
                    }
                }
            }

            await CallAsync(instance, "Execute", Opnum.InstanceExecute, null, cancellationToken).ConfigureAwait(false);
            var output = await FindObjectAsync(instance, "Output", Opnum.InstanceOutput, null, cancellationToken)
                .ConfigureAwait(false);
            return output is null ? null : new AppHostElement(output);
        }
    }
}
