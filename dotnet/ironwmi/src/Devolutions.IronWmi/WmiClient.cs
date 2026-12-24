using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi;

/// <summary>What <see cref="WmiClient.PutAsync"/> does.</summary>
public enum PutMode
{
    CreateOrUpdate = WbemFlags.CreateOrUpdate,
    UpdateOnly = WbemFlags.UpdateOnly,
    CreateOnly = WbemFlags.CreateOnly,
}

/// <summary>
/// WMI over DCOM, for one namespace of one server. Safe for concurrent use. A lost connection is not opened again: connect
/// another client.
/// </summary>
/// <remarks>
/// The members fail with a <see cref="WmiException"/> when WMI refuses or fails the operation, with its WBEM code; a
/// <see cref="TimeoutException"/> after <see cref="WmiClientOptions.RequestTimeout"/>; an <see cref="RpcException"/> or an
/// <see cref="IOException"/> when the call does not go through or the connection is lost; and a
/// <see cref="WireFormatException"/> when the server's answer is malformed.
/// </remarks>
public sealed partial class WmiClient : IWmiRowClient, IWmiEventBatches, IAsyncDisposable, IDisposable
{
    private readonly WmiConnection _connection;
    private readonly ComObject _services;
    private readonly bool _ownsConnection;
    private readonly bool _ownsServices;

    /// <summary>The classes asked for, for the types of their keys and parameters.</summary>
    private readonly ConcurrentDictionary<string, ClassType> _classes = new(StringComparer.OrdinalIgnoreCase);

    private WmiClient(
        WmiConnection connection,
        ComObject services,
        string ns,
        WbemContext? context,
        bool ownsConnection = false,
        bool ownsServices = true)
    {
        _connection = connection;
        _services = services;
        _ownsConnection = ownsConnection;
        _ownsServices = ownsServices;
        Namespace = ns;
        Home = new WmiHome(connection.Options.ServerName, ns);
        Context = context;
    }

    /// <summary>The WMI namespace.</summary>
    public string Namespace { get; }

    /// <summary>Where the objects of this client are.</summary>
    private WmiHome Home { get; }

    /// <summary>The context sent with every call.</summary>
    public WbemContext? Context { get; }

    /// <summary>Connects, authenticates and logs in to <see cref="WmiClientOptions.Namespace"/>.</summary>
    /// <exception cref="ArgumentException">An option is missing or invalid, such as the credential.</exception>
    /// <exception cref="IronMeta.Security.SecurityContextException">
    /// The authentication failed, or the server refused the account.
    /// </exception>
    /// <exception cref="WmiException">
    /// The login failed: <see cref="WbemStatus.InvalidNamespace"/>, or <see cref="WbemStatus.AccessDenied"/> when the account
    /// has no access to the namespace.
    /// </exception>
    /// <exception cref="TimeoutException">It took more than <see cref="WmiClientOptions.ConnectTimeout"/>.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">The server cannot be reached.</exception>
    public static async Task<WmiClient> ConnectAsync(
        WmiClientOptions options, CancellationToken cancellationToken = default)
    {
        var connection = new WmiConnection(options);
        try
        {
            var services = await connection.LoginAsync(
                (dcom, ct) => LoginAsync(dcom, options, ct), cancellationToken).ConfigureAwait(false);
            return new WmiClient(connection, services, options.Namespace, options.Context, ownsConnection: true);
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<ComObject> LoginAsync(
        DcomClient dcom, WmiClientOptions options, CancellationToken cancellationToken)
    {
        var login = await dcom
            .ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLevel1Login, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            if (options.ClientName is { } name)
            {
                await SetClientInfoAsync(login, name, cancellationToken).ConfigureAwait(false);
            }

            return await WmiConnection.SendInterfaceAsync(
                login, LoginOperation.Login(options.Namespace, options.Locale), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await WmiConnection.ReleaseAsync(login).ConfigureAwait(false);
        }
    }

    private static async Task SetClientInfoAsync(ComObject login, string name, CancellationToken cancellationToken)
    {
        ComObject? clientId = null;
        try
        {
            clientId = await login
                .QueryInterfaceAsync(WmiId.IidWbemLoginClientId, cancellationToken).ConfigureAwait(false);
            await WmiConnection.SendAsync(
                clientId, LoginOperation.SetClientInfo(name, Environment.ProcessId), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is WmiException or RpcException { Error: not RpcError.ConnectionClosed })
        {
            // Only for the server's logs: not every server takes it.
        }
        finally
        {
            await WmiConnection.ReleaseAsync(clientId).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// This client with another context, or none. It shares this client's connection, and ends with it: it need not be
    /// disposed.
    /// </summary>
    public WmiClient WithContext(WbemContext? context) =>
        new(_connection, _services, Namespace, context, ownsServices: false);

    /// <summary>
    /// A client for a namespace below this one, such as <c>security</c>. It shares this client's connection, and ends with it.
    /// </summary>
    public async Task<WmiClient> OpenNamespaceAsync(string ns, CancellationToken cancellationToken = default)
    {
        var services = await _connection.GetInterfaceAsync(
            _services, ServicesOperation.OpenNamespace(ns, 0, Context), cancellationToken).ConfigureAwait(false);
        return Child(ns, services);
    }

    private WmiClient Child(string ns, ComObject services) =>
        new(_connection, services, $"{Namespace.TrimEnd('\\', '/')}\\{ns}", Context);

    /// <summary>
    /// The instances that a WQL query gives, read a response at a time. The classes that a schema query gives are left out:
    /// see <see cref="OpenQueryAsync"/>.
    /// </summary>
    public IAsyncEnumerable<InstanceType> QueryAsync(string wql, CancellationToken cancellationToken = default) =>
        InstancesAsync(ServicesOperation.ExecQuery(wql, ServicesOperation.EnumerationFlags, Context), cancellationToken);

    /// <summary>
    /// The same as <see cref="QueryAsync"/>, with .NET values, and as over WinRM: a reference has no server, nor a namespace when
    /// it is that of the client, and an empty array is null; <see cref="WmiRow.From(InstanceType)"/> keeps them. The rows have
    /// their path, and the keys even when the query selects other properties.
    /// </summary>
    public async IAsyncEnumerable<WmiRow> QueryRowsAsync(
        string wql, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var query = ServicesOperation.ExecQuery(
            wql, ServicesOperation.EnumerationFlags | WbemFlags.EnsureLocatable, Context);
        await foreach (var instance in InstancesAsync(query, cancellationToken).ConfigureAwait(false))
        {
            yield return WmiRow.Located(instance, Home);
        }
    }

    /// <summary>
    /// The objects associated with <paramref name="instance"/>, one that this client gave (WQL <c>ASSOCIATORS OF</c>).
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The object has no path, since the query that gave it left out a key; or a condition is not a name.
    /// </exception>
    public IAsyncEnumerable<InstanceType> AssociatorsAsync(
        InstanceType instance, AssociationFilter? filter = null, CancellationToken cancellationToken = default) =>
        AssociatorsAsync(PathOf(instance), filter, cancellationToken);

    /// <summary>The objects associated with the one at <paramref name="path"/>, which may name its namespace.</summary>
    /// <exception cref="ArgumentException">A condition is not a name.</exception>
    public IAsyncEnumerable<InstanceType> AssociatorsAsync(
        string path, AssociationFilter? filter = null, CancellationToken cancellationToken = default) =>
        QueryAsync(AssociationQuery.Create(AssociationKind.Associators, path, filter), cancellationToken);

    /// <summary>
    /// The associations that refer to <paramref name="instance"/>, one that this client gave (WQL <c>REFERENCES OF</c>).
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The object has no path, since the query that gave it left out a key; or a condition is not a name.
    /// </exception>
    public IAsyncEnumerable<InstanceType> ReferencesAsync(
        InstanceType instance, AssociationFilter? filter = null, CancellationToken cancellationToken = default) =>
        ReferencesAsync(PathOf(instance), filter, cancellationToken);

    /// <summary>
    /// The associations that refer to the object at <paramref name="path"/>, which may name its namespace.
    /// </summary>
    /// <exception cref="ArgumentException">A condition is not a name.</exception>
    public IAsyncEnumerable<InstanceType> ReferencesAsync(
        string path, AssociationFilter? filter = null, CancellationToken cancellationToken = default) =>
        QueryAsync(AssociationQuery.Create(AssociationKind.References, path, filter), cancellationToken);

    private static string PathOf(InstanceType instance) => instance.RelativePath() ?? throw new ArgumentException(
        "the object has no path: the query that gave it left out a key", nameof(instance));

    /// <summary>The instances of a class.</summary>
    /// <param name="className">The class.</param>
    /// <param name="includeSubclasses">Whether the instances of its subclasses are too.</param>
    /// <param name="cancellationToken">Cancels the enumeration.</param>
    public IAsyncEnumerable<InstanceType> EnumerateAsync(
        string className, bool includeSubclasses = true, CancellationToken cancellationToken = default) =>
        InstancesAsync(
            ServicesOperation.CreateInstanceEnum(className, EnumerationFlags(includeSubclasses), Context),
            cancellationToken);

    /// <summary>The subclasses of a class.</summary>
    /// <param name="superclass">The class; empty for every class of the namespace.</param>
    /// <param name="includeIndirect">Whether the subclasses of its subclasses are too.</param>
    /// <param name="cancellationToken">Cancels the enumeration.</param>
    public async IAsyncEnumerable<ClassType> EnumerateClassesAsync(
        string superclass = "",
        bool includeIndirect = true,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var operation = ServicesOperation.CreateClassEnum(superclass, EnumerationFlags(includeIndirect), Context);
        await foreach (var unit in ObjectsAsync(operation, cancellationToken).ConfigureAwait(false))
        {
            if (unit.Object.AsClass() is { } classType)
            {
                yield return classType;
            }
        }
    }

    /// <summary>
    /// Runs a WQL query whose results are read a page at a time. Schema queries, such as
    /// <c>SELECT * FROM meta_class</c>, give classes.
    /// </summary>
    /// <param name="wql">The query.</param>
    /// <param name="isForwardOnly">
    /// Whether the server may forget the objects it returned. Otherwise, the results can be read again and cloned.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<WmiQueryResults> OpenQueryAsync(
        string wql, bool isForwardOnly = true, CancellationToken cancellationToken = default) => OpenAsync(
        ServicesOperation.ExecQuery(
            wql,
            isForwardOnly ? ServicesOperation.EnumerationFlags : WbemFlags.ReturnImmediately,
            Context),
        cancellationToken);

    private static int EnumerationFlags(bool isDeep) =>
        ServicesOperation.EnumerationFlags | (isDeep ? 0 : WbemFlags.Shallow);

    private async Task<WmiQueryResults> OpenAsync(
        WmiOperation<ObjRef> operation, CancellationToken cancellationToken) =>
        await WmiQueryResults.NewAsync(
            _connection,
            await _connection.GetInterfaceAsync(_services, operation, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);

    private async IAsyncEnumerable<EncodingUnit> ObjectsAsync(
        WmiOperation<ObjRef> operation, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var results = await OpenAsync(operation, cancellationToken).ConfigureAwait(false);
        await using (results.ConfigureAwait(false))
        {
            await foreach (var unit in results.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                yield return unit;
            }
        }
    }

    private async IAsyncEnumerable<InstanceType> InstancesAsync(
        WmiOperation<ObjRef> operation, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await foreach (var unit in ObjectsAsync(operation, cancellationToken).ConfigureAwait(false))
        {
            if (unit.Object.AsInstance() is { } instance)
            {
                yield return instance;
            }
        }
    }

    /// <summary>
    /// The instance at a path, such as <c>Win32_Process.Handle="4"</c> (see <see cref="ObjectPath"/>), or
    /// <c>Win32_OperatingSystem=@</c> for a class with a single one.
    /// </summary>
    /// <exception cref="ArgumentException">The path is that of a class.</exception>
    public async Task<InstanceType> GetAsync(string path, CancellationToken cancellationToken = default) =>
        AsInstance(await GetObjectAsync(path, 0, cancellationToken).ConfigureAwait(false), path);

    /// <summary>The definition of a class.</summary>
    /// <param name="className">The class.</param>
    /// <param name="includeAmended">Whether it has its descriptions, in the language of the login.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="ArgumentException">The name is the path of an instance.</exception>
    public async Task<ClassType> GetClassAsync(
        string className, bool includeAmended = false, CancellationToken cancellationToken = default)
    {
        var flags = includeAmended ? WbemFlags.UseAmendedQualifiers : 0;
        return (await GetObjectAsync(className, flags, cancellationToken).ConfigureAwait(false)).Object.AsClass()
            ?? throw new ArgumentException($"{className} is not a class", nameof(className));
    }

    private Task<EncodingUnit> GetObjectAsync(string path, int flags, CancellationToken cancellationToken) =>
        CallAsync(ServicesOperation.GetObject(path, flags, Context), cancellationToken);

    private static InstanceType AsInstance(EncodingUnit unit, string path) => unit.Object.AsInstance()
        ?? throw new ArgumentException($"{path} is not an instance", nameof(path));

    /// <summary>
    /// Calls a method of the instance at a path or, with the name of the class, a static one. The parameters get the types of
    /// the definition of the class, which is asked once per client.
    /// </summary>
    /// <param name="path">The path of the instance, or the name of the class.</param>
    /// <param name="method">The method.</param>
    /// <param name="parameters">The input parameters. Those left out are null.</param>
    /// <param name="cancellationToken">Cancels the wait; the method may still run.</param>
    /// <returns>
    /// The output parameters, <c>ReturnValue</c> included, which says whether the method itself succeeded; null for a method
    /// without any.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// The class has no such method, or the method no such parameter, or the parameter another type.
    /// </exception>
    public async Task<InstanceType?> InvokeAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)>? parameters = null,
        CancellationToken cancellationToken = default)
    {
        var input = await InputAsync(path, method, parameters, cancellationToken).ConfigureAwait(false);
        return await CallAsync(ServicesOperation.ExecMethod(path, method, input, 0, Context), cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// <c>Win32_OperatingSystem.Win32Shutdown</c>, in the namespace <c>root\cimv2</c>: restarts the server, for instance. It
    /// returns when the shutdown has begun.
    /// </summary>
    /// <param name="action">What to do.</param>
    /// <param name="isForced">Ends the programs that do not agree, whose users lose their work.</param>
    /// <param name="cancellationToken">Cancels the wait; the server may still shut down.</param>
    /// <exception cref="WmiMethodException">Windows refused.</exception>
    public async Task ShutDownAsync(WmiShutdown action, bool isForced = false, CancellationToken cancellationToken = default)
    {
        string? path = null;
        await foreach (var system in QueryAsync("SELECT * FROM Win32_OperatingSystem", cancellationToken).ConfigureAwait(false))
        {
            path ??= system.RelativePath();
        }

        const string Method = "Win32Shutdown";
        var output = await InvokeAsync(
            path ?? throw new WireFormatException("the server has no Win32_OperatingSystem"),
            Method,
            [("Flags", new CimValue.Sint32((int)action | (isForced ? 4 : 0))), ("Reserved", new CimValue.Sint32(0))],
            cancellationToken).ConfigureAwait(false);
        WmiMethodException.Check(Method, output);
    }

    /// <summary>
    /// The registry of the server, in the view of 64-bit programs or, with 32, in that of the others. A 32-bit server has no
    /// 64-bit view: the calls fail. The client is on the namespace <c>root\cimv2</c> or <c>root\default</c>.
    /// </summary>
    public WmiRegistry OpenRegistry(int bits = 64) => new(this, bits);

    /// <summary>The definition of a class, asked for once.</summary>
    private async Task<ClassType> CachedClassAsync(string className, CancellationToken cancellationToken) =>
        _classes.TryGetValue(className, out var known)
            ? known
            : _classes.GetOrAdd(className, await GetClassAsync(className, false, cancellationToken).ConfigureAwait(false));

    private async Task<InstanceType?> InputAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)>? parameters,
        CancellationToken cancellationToken)
    {
        var className = ObjectPath.PathClass(path) ?? throw new ArgumentException("the path names no class", nameof(path));
        var classType = await CachedClassAsync(className, cancellationToken).ConfigureAwait(false);
        var signature = classType.Method(method)
            ?? throw new ArgumentException($"{className} has no method {method}", nameof(method));
        var input = signature.InputParameters();
        if (parameters is null or [])
        {
            return input;
        }

        if (input is null)
        {
            throw new ArgumentException($"{method} has no input parameters", nameof(parameters));
        }

        foreach (var (name, value) in parameters)
        {
            input.Set(name, value);
        }

        return input;
    }

    /// <summary>
    /// Creates or updates an instance: one from <see cref="ClassType.SpawnInstance"/> or from the server, with its properties
    /// set.
    /// </summary>
    public Task PutAsync(
        InstanceType instance, PutMode mode = PutMode.CreateOrUpdate, CancellationToken cancellationToken = default) =>
        CallAsync(ServicesOperation.PutInstance(instance, (int)mode, Context), cancellationToken);

    /// <summary>Deletes the instance at a path.</summary>
    public Task DeleteAsync(string path, CancellationToken cancellationToken = default) =>
        CallAsync(ServicesOperation.DeleteInstance(path, 0, Context), cancellationToken);

    /// <summary>Creates or updates a class.</summary>
    public Task PutClassAsync(
        ClassType classType, PutMode mode = PutMode.CreateOrUpdate, CancellationToken cancellationToken = default) =>
        CallAsync(ServicesOperation.PutClass(classType, (int)mode, Context), cancellationToken);

    /// <summary>Deletes a class, its subclasses and their instances.</summary>
    public Task DeleteClassAsync(string className, CancellationToken cancellationToken = default) =>
        CallAsync(ServicesOperation.DeleteClass(className, 0, Context), cancellationToken);

    /// <summary>
    /// Starts <see cref="GetAsync"/>, or a <see cref="GetClassAsync"/>, and returns without waiting for the object.
    /// </summary>
    public Task<WmiPendingCall<EncodingUnit>> StartGetAsync(string path, CancellationToken cancellationToken = default) =>
        StartAsync(ServicesOperation.StartGetObject(path, 0, Context), CallResultOperation.GetObject, cancellationToken);

    /// <summary>Starts <see cref="InvokeAsync"/>, and returns without waiting for the output parameters.</summary>
    public async Task<WmiPendingCall<InstanceType>> StartInvokeAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)>? parameters = null,
        CancellationToken cancellationToken = default)
    {
        var input = await InputAsync(path, method, parameters, cancellationToken).ConfigureAwait(false);
        var result = await _connection.GetInterfaceAsync(
            _services, ServicesOperation.StartExecMethod(path, method, input, 0, Context), cancellationToken)
            .ConfigureAwait(false);
        return new(_connection, result, async (wait, ct) =>
        {
            var poll = await _connection.CallAsync(result, CallResultOperation.GetObject(wait), ct).ConfigureAwait(false);
            return new(poll.IsReady, CallResultOperation.OutputParameters(poll.Value));
        });
    }

    /// <summary>
    /// Starts <see cref="PutAsync"/>, and returns without waiting for its end. The result is the path of the instance.
    /// </summary>
    public Task<WmiPendingCall<string>> StartPutAsync(
        InstanceType instance, PutMode mode = PutMode.CreateOrUpdate, CancellationToken cancellationToken = default) =>
        StartAsync(
            ServicesOperation.StartPutInstance(instance, (int)mode, Context),
            CallResultOperation.GetString,
            cancellationToken);

    /// <summary>Starts <see cref="DeleteAsync"/>, and returns without waiting for its end.</summary>
    public Task<WmiPendingCall<WbemStatus>> StartDeleteAsync(
        string path, CancellationToken cancellationToken = default) => StartAsync(
        ServicesOperation.StartDeleteInstance(path, 0, Context), CallResultOperation.GetStatus, cancellationToken);

    /// <summary>Starts <see cref="OpenNamespaceAsync"/>, and returns without waiting for its end.</summary>
    public async Task<WmiPendingCall<WmiClient>> StartOpenNamespaceAsync(
        string ns, CancellationToken cancellationToken = default)
    {
        var result = await _connection.GetInterfaceAsync(
            _services, ServicesOperation.StartOpenNamespace(ns, 0, Context), cancellationToken).ConfigureAwait(false);
        return new(_connection, result, async (wait, ct) =>
        {
            var poll = await _connection.CallAsync(result, CallResultOperation.GetServices(wait), ct).ConfigureAwait(false);
            return poll is { IsReady: true, Value: { } services }
                ? new(true, Child(ns, await _connection.UnmarshalAsync(result, services, ct).ConfigureAwait(false)))
                : default;
        });
    }

    private async Task<WmiPendingCall<T>> StartAsync<T>(
        WmiOperation<ObjRef> operation, Func<int, WmiOperation<Poll<T>>> poll, CancellationToken cancellationToken)
    {
        var result = await _connection.GetInterfaceAsync(_services, operation, cancellationToken).ConfigureAwait(false);
        return new(_connection, result, (wait, ct) => _connection.CallAsync(result, poll(wait), ct));
    }

    /// <summary>
    /// Subscribes to a WQL event query, such as
    /// <c>SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'</c>.
    /// </summary>
    public async Task<WmiSubscription> SubscribeAsync(string wql, CancellationToken cancellationToken = default) => new(
        _connection,
        await _connection.GetInterfaceAsync(
            _services,
            ServicesOperation.ExecNotificationQuery(wql, ServicesOperation.EnumerationFlags, Context),
            cancellationToken).ConfigureAwait(false));

    /// <inheritdoc />
    public async IAsyncEnumerable<WmiRow> WatchRowsAsync(
        string wql, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await using var subscription = await SubscribeAsync(wql, cancellationToken).ConfigureAwait(false);
        await foreach (var instance in subscription.ReadAllAsync(cancellationToken).ConfigureAwait(false))
        {
            yield return WmiRow.Portable(instance, Home);
        }
    }

    async IAsyncEnumerable<IReadOnlyList<WmiRow>> IWmiEventBatches.WatchBatchesAsync(
        string wql, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await using var subscription = await SubscribeAsync(wql, cancellationToken).ConfigureAwait(false);
        yield return [];
        while (!subscription.IsEnded)
        {
            var instances = await subscription.NextAsync(TimeSpan.FromSeconds(20), cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            yield return [.. instances.Select(instance => WmiRow.Portable(instance, Home))];
        }
    }

    /// <summary>The sink of the server for this namespace, through which a client raises events.</summary>
    public async Task<WmiObjectSink> OpenObjectSinkAsync(CancellationToken cancellationToken = default) => new(
        _connection,
        await _connection.GetInterfaceAsync(_services, ServicesOperation.QueryObjectSink(), cancellationToken)
            .ConfigureAwait(false));

    /// <summary>A refresher, which reads many objects again with one call.</summary>
    /// <param name="clientName">The NetBIOS name of this machine, by which the server tells its clients apart.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<WmiRefresher> CreateRefresherAsync(
        string clientName = "IRONWMI", CancellationToken cancellationToken = default) => new(
        this,
        _connection,
        await _connection.QueryInterfaceAsync(_services, WmiId.IidWbemRefreshingServices, cancellationToken)
            .ConfigureAwait(false),
        new RefresherId(clientName, (uint)Environment.ProcessId, Guid.NewGuid()));

    private Task<T> CallAsync<T>(WmiOperation<T> operation, CancellationToken cancellationToken) =>
        _connection.CallAsync(_services, operation, cancellationToken);

    /// <summary>
    /// Releases the namespace and, for the client that <see cref="ConnectAsync"/> returned, closes the connections: the
    /// clients and objects that came from it end too.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (_ownsServices)
        {
            await WmiConnection.ReleaseAsync(_services).ConfigureAwait(false);
        }

        if (_ownsConnection)
        {
            await _connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>The same, without waiting: the server may still be told in the background.</summary>
    public void Dispose() => _ = DisposeAsync().AsTask().ContinueWith(
        static t => _ = t.Exception,
        CancellationToken.None,
        TaskContinuationOptions.OnlyOnFaulted,
        TaskScheduler.Default);
}
