using System.Net.Sockets;
using Devolutions.IronLdap.Connector;

namespace Devolutions.IronLdap.Server;

/// <summary>
/// An in-memory LDAP server with the extensions of Active Directory, for tests. It answers the requests of a connection
/// in order.
/// </summary>
public sealed class LdapServer
{
    /// <summary>
    /// The attribute that holds a user's password, for simple and NTLM binds. No search returns it, or can probe it.
    /// </summary>
    public const string PasswordAttribute = "userPassword";

    /// <summary>The attribute that holds a user's account name, for NTLM and Kerberos binds.</summary>
    public const string AccountAttribute = "sAMAccountName";

    /// <summary>The attribute that holds a user's client certificates (DER), for <c>EXTERNAL</c> binds.</summary>
    public const string CertificateAttribute = "userCertificate";

    private readonly LdapDirectory _directory;
    private readonly object _lock = new();
    private TaskCompletionSource _change = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <param name="directory">The directory, which then belongs to the server: see <see cref="Access{T}"/>.</param>
    /// <param name="options">The defaults when null.</param>
    public LdapServer(LdapDirectory directory, LdapServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(directory);
        _directory = directory;
        Options = options ?? new LdapServerOptions();
        ChannelBinding = Options.Certificate is { TargetCertificate: var certificate }
            && Options.ChannelBinding != ChannelBindingCheck.Never
                ? TlsChannelBinding.ServerEndPoint(certificate)
                : null;
    }

    public LdapServerOptions Options { get; }

    /// <summary>The channel binding clients must have on TLS; null not to check it.</summary>
    internal byte[]? ChannelBinding { get; }

    /// <summary>Ends when the directory changes.</summary>
    internal Task NextChange => Volatile.Read(ref _change).Task;

    /// <summary>Looks at the directory, or changes it, with no other access meanwhile.</summary>
    public T Access<T>(Func<LdapDirectory, T> function)
    {
        ArgumentNullException.ThrowIfNull(function);
        TaskCompletionSource? changed = null;
        try
        {
            lock (_lock)
            {
                var usn = _directory.HighestUsn;
                try
                {
                    return function(_directory);
                }
                finally
                {
                    if (_directory.HighestUsn != usn)
                    {
                        changed = _change;
                        Volatile.Write(ref _change, new(TaskCreationOptions.RunContinuationsAsynchronously));
                    }
                }
            }
        }
        finally
        {
            changed?.TrySetResult();
        }
    }

    /// <inheritdoc cref="Access{T}"/>
    public void Access(Action<LdapDirectory> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        Access(directory =>
        {
            action(directory);
            return 0;
        });
    }

    /// <summary>
    /// Serves the connections of a listener, already started, until cancelled; then ends them all. An error of the
    /// listener itself ends this.
    /// </summary>
    /// <param name="listener">The listener, which the caller still owns.</param>
    /// <param name="isLdaps">Whether connections start with TLS, which needs a certificate.</param>
    /// <param name="cancellationToken">Stops the server.</param>
    public Task ListenAsync(TcpListener listener, bool isLdaps = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        if (isLdaps && Options.Certificate is null)
        {
            throw new InvalidOperationException("LDAPS needs a certificate (LdapServerOptions.Certificate)");
        }

        return Listening.RunAsync(
            listener,
            (stream, token) => ServeAsync(stream, isLdaps, token),
            Options.OnConnectionFailed,
            cancellationToken);
    }

    /// <summary>
    /// Serves a connection until the client ends it, then closes it. Throws when it ends otherwise: the client broke
    /// the protocol, or the connection.
    /// </summary>
    public async Task ServeAsync(Stream stream, bool isLdaps = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var connection = new ServerConnection(this);
        try
        {
            await connection.RunAsync(stream, isLdaps, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Serves the connections of Active Directory Web Services of a listener, as <see cref="ListenAsync"/>. The services have
    /// Get, Put, Create, Delete, Enumerate, Pull and Release, for the users of the directory with NTLM or Kerberos.
    /// </summary>
    /// <param name="listener">The listener, already started, which the caller still owns.</param>
    /// <param name="cancellationToken">Stops the server.</param>
    public Task ListenAdwsAsync(TcpListener listener, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        return Listening.RunAsync(listener, ServeAdwsAsync, Options.OnConnectionFailed, cancellationToken);
    }

    /// <summary>
    /// Serves a connection of Active Directory Web Services until the client ends it, then closes it. Throws when it ends
    /// otherwise, as <see cref="ServeAsync"/>.
    /// </summary>
    public async Task ServeAdwsAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (Options.SecurityContextFactory is null)
        {
            throw new InvalidOperationException("the web services need LdapServerOptions.SecurityContextFactory");
        }

        await using var owned = stream.ConfigureAwait(false);
        var connection = new ServerConnection(this) { IsAdws = true };
        await using var disposed = connection.ConfigureAwait(false);
        await new AdwsSession(this, connection).RunAsync(stream, cancellationToken).ConfigureAwait(false);
    }
}
