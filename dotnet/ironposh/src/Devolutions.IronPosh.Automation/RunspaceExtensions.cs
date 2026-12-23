namespace Devolutions.IronPosh.Automation;

using RunspacePool = System.Management.Automation.Runspaces.RunspacePool;

/// <summary>Opens runspaces without the traps of <c>BeginOpen</c>.</summary>
public static class RunspaceExtensions
{
    /// <summary>
    /// Opens the pool. Whoever awaits this may use the pool in any way: PowerShell itself completes
    /// <see cref="RunspacePool.BeginOpen"/> on the thread that must go on reading.
    /// </summary>
    /// <param name="pool">A pool that is not open yet.</param>
    /// <param name="cancellationToken">Gives up. The pool is then being closed, and of no more use.</param>
    /// <exception cref="System.Management.Automation.Remoting.PSRemotingTransportException">
    /// The session could not be opened; the inner exception says why.
    /// </exception>
    public static async Task OpenAsync(this RunspacePool pool, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pool);
        cancellationToken.ThrowIfCancellationRequested();
        var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pool.BeginOpen(
            result =>
            {
                try
                {
                    pool.EndOpen(result);
                    opened.TrySetResult();
                }
                catch (Exception e)
                {
                    opened.TrySetException(e);
                }
            },
            null);
        using (cancellationToken.Register(() =>
        {
            if (opened.TrySetCanceled(cancellationToken))
            {
                // Closing waits for the server.
                _ = Task.Run(pool.Dispose, CancellationToken.None);
            }
        }))
        {
            await opened.Task.ConfigureAwait(false);
        }
    }
}
