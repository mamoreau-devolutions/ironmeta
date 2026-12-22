using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Cli;

/// <summary>The commands on a connected client. Those that find instances print them.</summary>
internal abstract class Session : IAsyncDisposable
{
    /// <summary>The most events to ask for at once.</summary>
    protected const uint EventBatch = 10;

    public static async Task<Session> ConnectAsync(Tool tool, Arguments args, CancellationToken cancellationToken) =>
        args.Transport switch
        {
            Transport.Dcom => await DcomSession.ConnectAsync(tool, args, cancellationToken),
            Transport.CredSsp => throw new ToolException(
                "CredSSP is not supported: use -t winrm or -t https, which do not delegate the credentials"),
            _ => await WinRmSession.ConnectAsync(tool, args, cancellationToken),
        };

    public abstract Task QueryAsync(string wql, CancellationToken cancellationToken);

    public abstract Task GetAsync(string path, CancellationToken cancellationToken);

    /// <summary>Calls a method, and prints its output parameters.</summary>
    public abstract Task InvokeAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)> parameters,
        CancellationToken cancellationToken);

    /// <summary>Prints events as they come, <paramref name="count"/> at most.</summary>
    public abstract Task WatchAsync(string wql, ulong count, CancellationToken cancellationToken);

    public abstract Task QueryAssociatedAsync(
        AssociationKind kind, string path, AssociationFilter filter, CancellationToken cancellationToken);

    /// <summary>Creates an instance, and returns its path if the server gives it.</summary>
    public abstract Task<string?> CreateAsync(
        string className, IReadOnlyList<(string Name, CimValue Value)> values, CancellationToken cancellationToken);

    /// <summary>Changes properties of an instance.</summary>
    public abstract Task UpdateAsync(
        string path, IReadOnlyList<(string Name, CimValue Value)> values, CancellationToken cancellationToken);

    public abstract Task DeleteAsync(string path, CancellationToken cancellationToken);

    /// <summary>The names of the subclasses of a class, or of all the classes if it is empty.</summary>
    public abstract Task<IReadOnlyList<string>> ListClassesAsync(
        string superclass, bool includeIndirect, CancellationToken cancellationToken);

    public abstract Task<ClassSchema> GetClassAsync(string className, CancellationToken cancellationToken);

    public abstract Task<Identity> IdentifyAsync(CancellationToken cancellationToken);

    public abstract ValueTask DisposeAsync();

    /// <summary>All of <paramref name="items"/>: a query that fails half way prints nothing.</summary>
    protected static async Task<List<T>> AllAsync<T>(IAsyncEnumerable<T> items, CancellationToken cancellationToken)
    {
        var all = new List<T>();
        await foreach (var item in items.WithCancellation(cancellationToken))
        {
            all.Add(item);
        }

        return all;
    }

    /// <summary>How many events to ask for when <paramref name="count"/> are still to come.</summary>
    protected static uint Batch(ulong count) => (uint)Math.Min(count, EventBatch);
}
