using Devolutions.IronWmi.WinRm.Server;

namespace Devolutions.IronWmi.Server;

/// <summary>Serves a <see cref="Repository"/> with a <see cref="WinRmServer"/>. Every client may do everything.</summary>
public sealed class WmiService : IWinRmService
{
    public WmiService(Repository repository)
    {
        ArgumentNullException.ThrowIfNull(repository);
        Repository = repository;
    }

    public Repository Repository { get; }

    /// <inheritdoc />
    public IWinRmSession OpenSession(ClientIdentity identity) => new WmiResponder(Repository);
}
