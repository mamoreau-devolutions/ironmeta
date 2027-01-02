using System.Threading.Channels;
using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.State;

/// <summary>
/// An operation sent by <see cref="AppState.Run{T}"/>: it gets the client, or the exception when there is no connection to
/// use.
/// </summary>
public delegate Task ClientJob(HyperVClient? client, Exception? error);

/// <summary>The connection that an operation runs on.</summary>
public enum Lane
{
    /// <summary>The one that serves the window: later operations on the host wait for this one.</summary>
    Shared,

    /// <summary>One of its own, for what can take minutes.</summary>
    Dedicated,
}

/// <summary>What the main window shows of a host.</summary>
/// <param name="Vms">Empty when the service that knows them does not run.</param>
public sealed record HostContent(HostInfo Info, IReadOnlyList<VmSummary> Vms);

/// <summary>The connections to Hyper-V hosts, each in a task of its own off the UI thread.</summary>
public sealed class Backend
{
    private readonly Dictionary<string, Link> _links = [];

    public static async Task<HostContent> ReadHostAsync(HyperVClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        var info = await client.HostInfoAsync().ConfigureAwait(false);
        var vms = info.VmmsRunning ? await client.ListVmsAsync().ConfigureAwait(false) : [];
        return new HostContent(info, vms);
    }

    /// <summary>Connect to a host, in place of the connection that <paramref name="serverKey"/> has.</summary>
    public Task<HostContent> Connect(string serverKey, ServerConnectionConfig config)
    {
        var content = new TaskCompletionSource<HostContent>(TaskCreationOptions.RunContinuationsAsynchronously);
        var jobs = Channel.CreateUnbounded<ClientJob>(new UnboundedChannelOptions { SingleReader = true });
        if (_links.Remove(serverKey, out var old))
        {
            old.Jobs.Writer.TryComplete();
        }

        _links[serverKey] = new Link(config, jobs);
        _ = Task.Run(() => ServeAsync(config, content, jobs.Reader));
        return content.Task;
    }

    /// <summary>The connection ends after the operations that wait for it.</summary>
    public void Disconnect(string serverKey)
    {
        if (_links.Remove(serverKey, out var link))
        {
            link.Jobs.Writer.TryComplete();
        }
    }

    /// <summary>Close all the connections, when the application ends.</summary>
    public void DisconnectAll()
    {
        foreach (var link in _links.Values)
        {
            link.Jobs.Writer.TryComplete();
        }

        _links.Clear();
    }

    public void Run(string serverKey, Lane lane, ClientJob job)
    {
        ArgumentNullException.ThrowIfNull(job);
        if (!_links.TryGetValue(serverKey, out var link))
        {
            _ = Task.Run(() => job(null, NotConnected()));
            return;
        }

        if (lane == Lane.Shared)
        {
            if (!link.Jobs.Writer.TryWrite(job))
            {
                _ = Task.Run(() => job(null, NotConnected()));
            }

            return;
        }

        var config = link.Config;
        _ = Task.Run(async () =>
        {
            HyperVClient client;
            try
            {
                client = await HyperVClient.ConnectAsync(config).ConfigureAwait(false);
            }
            catch (Exception error)
            {
                await job(null, error).ConfigureAwait(false);
                return;
            }

            await using (client.ConfigureAwait(false))
            {
                await job(client, null).ConfigureAwait(false);
            }
        });
    }

    private static HvException NotConnected() => HvException.InvalidInput("There is no connection to the server.");

    /// <summary>Run the operations of a host one after the other, until the <see cref="Link"/> is removed.</summary>
    private static async Task ServeAsync(
        ServerConnectionConfig config, TaskCompletionSource<HostContent> content, ChannelReader<ClientJob> jobs)
    {
        HyperVClient? client = null;
        try
        {
            client = await HyperVClient.ConnectAsync(config).ConfigureAwait(false);
            var first = await ReadHostAsync(client).ConfigureAwait(false);
            Log.Debug($"Connected to {config.Label}: {first.Vms.Count} virtual machines");
            content.TrySetResult(first);
        }
        catch (Exception error)
        {
            if (client is not null)
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }

            content.TrySetException(error);
            await foreach (var job in jobs.ReadAllAsync().ConfigureAwait(false))
            {
                await job(null, NotConnected()).ConfigureAwait(false);
            }

            return;
        }

        await using (client.ConfigureAwait(false))
        {
            await foreach (var job in jobs.ReadAllAsync().ConfigureAwait(false))
            {
                await job(client, null).ConfigureAwait(false);
            }
        }
    }

    private sealed record Link(ServerConnectionConfig Config, Channel<ClientJob> Jobs);
}
