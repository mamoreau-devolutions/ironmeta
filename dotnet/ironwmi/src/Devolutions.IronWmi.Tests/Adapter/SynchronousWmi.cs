using System.Collections;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.Tests.Adapter;

/// <summary>
/// How an application whose calls block can use <see cref="WmiClient"/>: one connection to a namespace, and calls that return
/// when the server has answered. They can be made from any thread, also from that of a window.
/// </summary>
internal sealed class SynchronousWmi : IDisposable
{
    private readonly WmiClient _client;

    /// <summary>Connects. The time limits are those of <paramref name="options"/>.</summary>
    public SynchronousWmi(WmiClientOptions options, CancellationToken cancellationToken = default) =>
        _client = Wait(() => WmiClient.ConnectAsync(options, cancellationToken));

    /// <summary>
    /// The objects that a query gives, read as they are enumerated: stopping early leaves the rest on the server.
    /// </summary>
    public IEnumerable<WmiRow> Query(string wql, CancellationToken cancellationToken = default) =>
        new Rows(_client, wql, cancellationToken);

    public InstanceType Get(string path) => Wait(() => _client.GetAsync(path));

    /// <summary>Calls a method, and gives its output parameters, <c>ReturnValue</c> included.</summary>
    /// <param name="path">The object, or the class for a static method.</param>
    /// <param name="method">The method.</param>
    /// <param name="parameters">The input parameters.</param>
    public WmiRow? Invoke(string path, string method, params (string Name, CimValue Value)[] parameters) =>
        Wait(() => _client.InvokeAsync(path, method, parameters)) is { } output ? WmiRow.From(output) : null;

    public void Put(InstanceType instance) => Wait(() => _client.PutAsync(instance));

    public void Delete(string path) => Wait(() => _client.DeleteAsync(path));

    public void Dispose() => Wait(() => _client.DisposeAsync().AsTask());

    /// <summary>
    /// On the thread pool, so that nothing has to come back to this thread, which waits. The exception is that of the call, not
    /// an <see cref="AggregateException"/>.
    /// </summary>
    private static T Wait<T>(Func<Task<T>> call) => Task.Run(call).GetAwaiter().GetResult();

    private static void Wait(Func<Task> call) => Task.Run(call).GetAwaiter().GetResult();

    private sealed class Rows(WmiClient client, string wql, CancellationToken cancellationToken) : IEnumerable<WmiRow>
    {
        public IEnumerator<WmiRow> GetEnumerator()
        {
            var rows = client.QueryRowsAsync(wql, cancellationToken).GetAsyncEnumerator(cancellationToken);
            try
            {
                while (Wait(() => rows.MoveNextAsync().AsTask()))
                {
                    yield return rows.Current;
                }
            }
            finally
            {
                Wait(() => rows.DisposeAsync().AsTask());
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
