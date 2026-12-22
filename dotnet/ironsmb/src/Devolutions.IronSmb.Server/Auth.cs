using System.Net;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSmb.Server;

/// <summary>
/// The server side of an authentication, whose step runs while the state of the server is not locked: an account that
/// is disposed of, or used again, in the meantime does no harm.
/// </summary>
internal sealed class Acceptor : IDisposable
{
    private readonly IReadOnlyList<NetworkCredential> _accounts;
    private readonly ISecurityContext _context;
    private bool _busy;
    private bool _disposed;

    public Acceptor(ISecurityContextFactory factory, IReadOnlyList<NetworkCredential> accounts)
    {
        _accounts = accounts;
        _context = factory.CreateServer(new ServerSecurityOptions { Accounts = accounts });
    }

    /// <summary>Whether a step can begin: the last one has ended.</summary>
    public bool TryBegin() => !_busy && !_disposed && (_busy = true);

    /// <summary>Runs the step that began, without the lock.</summary>
    public ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken) =>
        _context.StepAsync(token, cancellationToken);

    /// <summary>Ends the step; whether the authentication still counts.</summary>
    public bool End()
    {
        _busy = false;
        if (_disposed)
        {
            _context.Dispose();
        }

        return !_disposed;
    }

    /// <summary>
    /// After the last step: the user, as <c>DOMAIN\user</c> when the account has a domain, and the session key. Null
    /// for a client that is none of the accounts.
    /// </summary>
    /// <remarks>Accounts of two domains may have the same name: the domain tells them apart.</remarks>
    public (string User, byte[] SessionKey)? Result()
    {
        var client = _context.ClientName ?? "";
        var (name, domain) = client.IndexOf('\\') is >= 0 and var slash ? (client[(slash + 1)..], client[..slash])
            : client.LastIndexOf('@') is > 0 and var at ? (client[..at], client[(at + 1)..])
            : (client, "");

        // The domain the client gave picks one of the accounts with this name; without one, it is the first.
        var account = _accounts
            .FirstOrDefault(account => account.UserName.Equals(client, StringComparison.OrdinalIgnoreCase))
            ?? _accounts.FirstOrDefault(account => account.UserName.Equals(name, StringComparison.OrdinalIgnoreCase)
                && (domain.Length == 0 || account.Domain.Length == 0
                    || account.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)));
        return account is null ? null
            : (account.Domain.Length == 0 ? account.UserName : $@"{account.Domain}\{account.UserName}",
                _context.GetSessionKey());
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            if (!_busy)
            {
                _context.Dispose();
            }
        }
    }
}
