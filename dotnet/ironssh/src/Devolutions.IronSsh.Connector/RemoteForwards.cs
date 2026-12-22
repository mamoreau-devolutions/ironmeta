namespace Devolutions.IronSsh.Connector;

/// <summary>The remote forwardings of a connection, by address and port, each with where its channels go.</summary>
public sealed class RemoteForwards<T>
{
    private readonly List<(string Address, uint Port, T Target)> _forwards = [];

    /// <summary>Where the channels of every forwarding go.</summary>
    public IEnumerable<T> Targets => _forwards.Select(forward => forward.Target);

    /// <summary>Adds a forwarding (with the bound port, when the server chose it), replacing the same one.</summary>
    public void Set(string address, uint port, T target)
    {
        Remove(address, port);
        _forwards.Add((address, port, target));
    }

    public bool Remove(string address, uint port) => _forwards.RemoveAll(f => f.Address == address && f.Port == port) > 0;

    /// <summary>
    /// Finds the forwarding that a connection came through. Servers may report another form of the address than the one
    /// asked for (<c>127.0.0.1</c> for <c>localhost</c>): then the forwarding of every address on that port, or else any on
    /// it.
    /// </summary>
    public bool TryGet(string address, uint port, out T target)
    {
        var onPort = _forwards.Where(f => f.Port == port).ToList();
        var index = onPort.FindIndex(f => f.Address == address);
        if (index < 0)
        {
            index = onPort.FindIndex(f => f.Address is "" or "*" or "0.0.0.0" or "::");
        }

        target = onPort.Count == 0 ? default! : onPort[Math.Max(index, 0)].Target;
        return onPort.Count != 0;
    }
}
