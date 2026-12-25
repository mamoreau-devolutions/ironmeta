using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Cli;

/// <summary>The commands over DCOM.</summary>
internal sealed class DcomSession : Session
{
    private readonly Tool _tool;
    private readonly WmiClient _client;

    private DcomSession(Tool tool, WmiClient client)
    {
        _tool = tool;
        _client = client;
    }

    public override IWmiRowClient Rows => _client;

    public static new async Task<Session> ConnectAsync(Tool tool, Arguments args, CancellationToken cancellationToken) =>
        new DcomSession(tool, await WmiClient.ConnectAsync(Connections.Dcom(args, tool.Error), cancellationToken));

    public override Task QueryAsync(string wql, CancellationToken cancellationToken) =>
        PrintAsync(_client.QueryAsync(wql, cancellationToken), cancellationToken);

    private async Task PrintAsync(IAsyncEnumerable<InstanceType> instances, CancellationToken cancellationToken)
    {
        foreach (var instance in await AllAsync(instances, cancellationToken))
        {
            Print(instance);
        }
    }

    public override async Task GetAsync(string path, CancellationToken cancellationToken) =>
        Print(await _client.GetAsync(path, cancellationToken));

    public override async Task InvokeAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)> parameters,
        CancellationToken cancellationToken)
    {
        if (await _client.InvokeAsync(path, method, parameters, cancellationToken) is not { } output)
        {
            return;
        }

        foreach (var (name, value) in output.Properties())
        {
            _tool.Print($"{name} = {Syntax.Show(value)}");
        }
    }

    public override async Task WatchAsync(string wql, ulong count, CancellationToken cancellationToken) =>
        await Tool.UseAsync(await _client.SubscribeAsync(wql, cancellationToken), async subscription =>
        {
            while (count > 0)
            {
                var events = await subscription.NextAsync(TimeSpan.FromSeconds(1), Batch(count), cancellationToken);
                foreach (var instance in events)
                {
                    Print(instance);
                }

                await _tool.FlushAsync();
                count -= (ulong)events.Count;
                if (subscription.IsEnded && count > 0)
                {
                    throw new ToolException("the server ended the subscription");
                }
            }
        });

    public override Task QueryAssociatedAsync(
        AssociationKind kind, string path, AssociationFilter filter, CancellationToken cancellationToken) =>
        PrintAsync(
            kind == AssociationKind.Associators
                ? _client.AssociatorsAsync(path, filter, cancellationToken)
                : _client.ReferencesAsync(path, filter, cancellationToken),
            cancellationToken);

    public override async Task<string?> CreateAsync(
        string className, IReadOnlyList<(string Name, CimValue Value)> values, CancellationToken cancellationToken)
    {
        var instance = (await _client.GetClassAsync(className, cancellationToken: cancellationToken)).SpawnInstance();
        await PutAsync(instance, values, PutMode.CreateOnly, cancellationToken);
        return null;
    }

    public override async Task UpdateAsync(
        string path, IReadOnlyList<(string Name, CimValue Value)> values, CancellationToken cancellationToken) =>
        await PutAsync(await _client.GetAsync(path, cancellationToken), values, PutMode.UpdateOnly, cancellationToken);

    private Task PutAsync(
        InstanceType instance,
        IReadOnlyList<(string Name, CimValue Value)> values,
        PutMode mode,
        CancellationToken cancellationToken)
    {
        foreach (var (name, value) in values)
        {
            instance.Set(name, value);
        }

        return _client.PutAsync(instance, mode, cancellationToken);
    }

    public override Task DeleteAsync(string path, CancellationToken cancellationToken) =>
        _client.DeleteAsync(path, cancellationToken);

    public override async Task<IReadOnlyList<string>> ListClassesAsync(
        string superclass, bool includeIndirect, CancellationToken cancellationToken)
    {
        var classes = await AllAsync(
            _client.EnumerateClassesAsync(superclass, includeIndirect, cancellationToken), cancellationToken);
        return [.. classes.Select(c => c.Name).OfType<string>()];
    }

    public override async Task<ClassSchema> GetClassAsync(string className, CancellationToken cancellationToken) =>
        ClassSchema.FromClass(await _client.GetClassAsync(className, cancellationToken: cancellationToken));

    public override Task<Identity> IdentifyAsync(CancellationToken cancellationToken) =>
        throw new ToolException("identify needs WinRM");

    public override ValueTask DisposeAsync() => _client.DisposeAsync();

    private void Print(InstanceType instance)
    {
        _tool.Print(instance.RelativePath() ?? instance.ClassName);
        foreach (var (name, value) in instance.Properties())
        {
            _tool.Print($"  {name} = {Syntax.Show(value)}");
        }
    }
}
