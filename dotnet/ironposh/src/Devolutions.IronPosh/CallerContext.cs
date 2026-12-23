namespace Devolutions.IronPosh;

/// <summary>
/// The execution context of who started something: the Windows user that they impersonate, their culture and their other
/// <see cref="AsyncLocal{T}"/> values. What the server sends is received by one loop for the whole session, so the callbacks
/// of an application would otherwise run as who opened it.
/// </summary>
internal sealed class CallerContext
{
    /// <summary>Null when the caller keeps it to itself.</summary>
    private readonly ExecutionContext? _context = ExecutionContext.Capture();

    /// <summary>Starts something as the caller, on another thread.</summary>
    public Task Start(Func<Task> work)
    {
        if (_context is null)
        {
            // Not as who calls this, either.
            using (ExecutionContext.IsFlowSuppressed() ? default : ExecutionContext.SuppressFlow())
            {
                return Task.Run(work);
            }
        }

        Task? running = null;
        ExecutionContext.Run(_context, _ => running = Task.Run(work), null);
        return running!;
    }

    /// <summary>Runs something as the caller, on this thread.</summary>
    public void Run(Action work)
    {
        if (_context is null)
        {
            work();
            return;
        }

        ExecutionContext.Run(_context, _ => work(), null);
    }
}
