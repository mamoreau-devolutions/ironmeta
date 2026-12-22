using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Cli;

/// <summary>The commands over WinRM.</summary>
internal sealed class WinRmSession : Session
{
    /// <summary>What the client can wait for, at most.</summary>
    private static readonly TimeSpan MaxOperationTimeout = TimeSpan.FromDays(24);

    private readonly Tool _tool;
    private readonly WinRmClient _client;

    private WinRmSession(Tool tool, WinRmClient client)
    {
        _tool = tool;
        _client = client;
    }

    public static new async Task<Session> ConnectAsync(Tool tool, Arguments args, CancellationToken cancellationToken)
    {
        var client = new WinRmClient(Connections.WinRm(args, tool.Error), args.Namespace)
        {
            OperationTimeout = args.Timeout is not { } seconds ? TimeSpan.FromMinutes(1)
                : seconds < MaxOperationTimeout.TotalSeconds ? TimeSpan.FromSeconds((long)seconds)
                : MaxOperationTimeout,
            ContextOptions = [.. args.Context.Select(Option)],
        };
        try
        {
            await client.ConnectAsync(cancellationToken);
            return new WinRmSession(tool, client);
        }
        catch
        {
            await client.DisposeAsync();
            throw;
        }
    }

    public override async Task QueryAsync(string wql, CancellationToken cancellationToken) =>
        await PrintAsync(_client.QueryWithReferencesAsync(wql, cancellationToken), cancellationToken);

    public override async Task GetAsync(string path, CancellationToken cancellationToken)
    {
        var (className, keys) = Parse(path);
        await PrintAsync(await _client.GetAsync(className, keys, cancellationToken), cancellationToken);
    }

    public override async Task InvokeAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)> parameters,
        CancellationToken cancellationToken)
    {
        var (className, keys) = Parse(path);
        foreach (var (name, value) in await _client.InvokeTypedAsync(
            className, keys, method, parameters, cancellationToken))
        {
            _tool.Print($"{name} = {Syntax.Show(value)}");
        }
    }

    public override async Task WatchAsync(string wql, ulong count, CancellationToken cancellationToken) =>
        await Tool.UseAsync(
            await _client.SubscribeAsync(wql, cancellationToken: cancellationToken),
            async subscription =>
            {
                while (count > 0)
                {
                    var events = await subscription.NextAsync(
                        TimeSpan.FromSeconds(5), Batch(count), cancellationToken);
                    foreach (var instance in events)
                    {
                        await PrintAsync(instance, cancellationToken);
                    }

                    await _tool.FlushAsync();
                    count -= Math.Min(count, (ulong)events.Count);
                }

                await subscription.UnsubscribeAsync(cancellationToken);
            });

    public override async Task QueryAssociatedAsync(
        AssociationKind kind, string path, AssociationFilter filter, CancellationToken cancellationToken)
    {
        var (className, keys) = Parse(path);
        await PrintAsync(
            kind == AssociationKind.References
                ? _client.ReferencesAsync(className, keys, filter, cancellationToken)
                : _client.AssociatorsAsync(className, keys, filter, cancellationToken),
            cancellationToken);
    }

    public override async Task<string?> CreateAsync(
        string className, IReadOnlyList<(string Name, CimValue Value)> values, CancellationToken cancellationToken) =>
        (await _client.CreateAsync(className, Convert(values), cancellationToken)).ToPath();

    public override async Task UpdateAsync(
        string path, IReadOnlyList<(string Name, CimValue Value)> values, CancellationToken cancellationToken)
    {
        // As `winrm set`: the whole instance, with the new values, goes back.
        var (className, keys) = Parse(path);
        var properties = (await _client.GetAsync(className, keys, cancellationToken)).Properties;
        foreach (var (name, value) in Convert(values))
        {
            var index = properties.FindIndex(p => Syntax.EqualsIgnoreCase(p.Name, name));
            properties[index >= 0 ? index : throw new ToolException($"{className} has no property {name}")] =
                (properties[index].Name, value);
        }

        await _client.PutAsync(className, keys, properties, cancellationToken);
    }

    public override async Task DeleteAsync(string path, CancellationToken cancellationToken)
    {
        var (className, keys) = Parse(path);
        await _client.DeleteAsync(className, keys, cancellationToken);
    }

    public override Task<IReadOnlyList<string>> ListClassesAsync(
        string superclass, bool includeIndirect, CancellationToken cancellationToken) =>
        throw new ToolException("classes needs DCOM: WS-Management does not enumerate WMI classes");

    public override Task<ClassSchema> GetClassAsync(string className, CancellationToken cancellationToken) =>
        _client.GetClassAsync(className, cancellationToken);

    public override Task<Identity> IdentifyAsync(CancellationToken cancellationToken) =>
        _client.IdentifyAsync(cancellationToken);

    public override ValueTask DisposeAsync() => _client.DisposeAsync();

    /// <summary>
    /// A property of the context as a typed <c>wmi:</c> option, which Windows puts in the call's <c>IWbemContext</c>: without
    /// a type, the values reach the provider as strings.
    /// </summary>
    private static WsOption Option((string Name, ContextValue Value) property) => property.Value switch
    {
        ContextValue.I4 number => WmiOption.Int(property.Name, number.Value),
        ContextValue.Bool flag => WmiOption.Bool(property.Name, flag.Value),
        var text => WmiOption.String(property.Name, text.ToText()),
    };

    private static (string Class, List<(string Name, string Value)> Keys) Parse(string path)
    {
        try
        {
            return Syntax.ParsePath(path);
        }
        catch (FormatException e)
        {
            throw new ToolException(e.Message, e);
        }
    }

    private static List<(string Name, Value Value)> Convert(IReadOnlyList<(string Name, CimValue Value)> values) =>
    [
        .. values.Select(p => (p.Name, Value.FromCim(p.Value)
            ?? throw new ToolException($"{p.Name}: this value cannot be sent over WinRM"))),
    ];

    private async Task PrintAsync(IAsyncEnumerable<Instance> instances, CancellationToken cancellationToken)
    {
        foreach (var instance in await AllAsync(instances, cancellationToken))
        {
            await PrintAsync(instance, cancellationToken);
        }
    }

    private async Task PrintAsync(Instance instance, CancellationToken cancellationToken)
    {
        _tool.Print(await PathAsync(instance, cancellationToken));
        foreach (var (name, value) in instance.Properties)
        {
            _tool.Print($"  {name} = {Syntax.Show(value)}");
        }
    }

    /// <summary>The object path of an instance: the one the server gave, or one from the keys of its class.</summary>
    private async Task<string> PathAsync(Instance instance, CancellationToken cancellationToken)
    {
        if (instance.Reference is { } reference)
        {
            return reference.ToPath();
        }

        if (instance.ClassName is not { } className)
        {
            return "(selected properties)";
        }

        try
        {
            var schema = await _client.GetClassAsync(className, cancellationToken);
            return Syntax.InstancePath(className, [.. schema.Keys()], instance) ?? className;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // A server without class definitions.
            return className;
        }
    }
}
