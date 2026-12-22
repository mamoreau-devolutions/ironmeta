namespace Devolutions.IronWmi.WinRm;

/// <summary>A number of slots, given in the order they are asked for, which <see cref="SemaphoreSlim"/> does not promise.</summary>
internal sealed class SlotQueue(int count)
{
    private readonly object _gate = new();
    private readonly LinkedList<TaskCompletionSource> _waiting = new();
    private int _free = count;

    /// <summary>Waits for a slot. When it is canceled, no slot is taken.</summary>
    public async Task EnterAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        LinkedListNode<TaskCompletionSource> node;
        lock (_gate)
        {
            // A slot is free only when nobody waits.
            if (_free > 0)
            {
                _free--;
                return;
            }

            node = _waiting.AddLast(new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
        }

        using var registration = cancellationToken.UnsafeRegister(_ => Cancel(node, cancellationToken), null);
        await node.Value.Task.ConfigureAwait(false);
    }

    /// <summary>Gives a slot back: to the first that waits, if any.</summary>
    public void Leave()
    {
        lock (_gate)
        {
            if (_waiting.First is not { } first)
            {
                _free++;
                return;
            }

            _waiting.RemoveFirst();
            first.Value.SetResult();
        }
    }

    private void Cancel(LinkedListNode<TaskCompletionSource> node, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            // No longer in the list: it got its slot.
            if (node.List is not null)
            {
                _waiting.Remove(node);
                node.Value.SetCanceled(cancellationToken);
            }
        }
    }
}
