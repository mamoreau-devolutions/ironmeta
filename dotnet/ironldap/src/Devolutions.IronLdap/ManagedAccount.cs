using System.Net;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap;

/// <summary>
/// A group managed service account, whose password this reads from Active Directory when a login needs it.
/// </summary>
/// <remarks>
/// The password is kept until Active Directory says to read it again, and cleared then or by <see cref="Dispose"/>. The
/// credentials that a login gets are its own: .NET clears them when it collects them, but not a string made from them, such as
/// <see cref="NetworkCredential.Password"/>.
/// </remarks>
/// <example>
/// <code>
/// using var account = new ManagedAccount(
///     dn, "app$", "EXAMPLE.COM", token => LdapClient.ConnectAsync(ldapOptions, token));
/// var client = await account.LogOnAsync(
///     (credential, token) => ConnectToSqlAsync(credential, token), exception => IsRefused(exception), cancellationToken);
/// </code>
/// </example>
public sealed class ManagedAccount : IDisposable
{
    private readonly string _distinguishedName;
    private readonly string _userName;
    private readonly string _domain;
    private readonly Func<CancellationToken, Task<LdapClient>> _connect;
    private readonly TimeProvider _time;

    /// <summary>Also keeps logins that start together from each reading the password.</summary>
    private readonly SemaphoreSlim _lock = new(1, 1);

    private ManagedPassword? _password;
    private long _readAt;
    private int _reads;
    private bool _isDisposed;

    /// <param name="distinguishedName">
    /// The entry of the account: <see cref="LdapClient.FindPrincipalsByNameAsync"/> finds it from <c>DOMAIN\account$</c>.
    /// </param>
    /// <param name="userName">The name to log in with, such as <c>app$</c>.</param>
    /// <param name="domain">Its domain or Kerberos realm.</param>
    /// <param name="connect">
    /// Opens a connection with TLS or a bind that encrypts, as an account that the managed one lets read its password
    /// (<c>PrincipalsAllowedToRetrieveManagedPassword</c>), such as the computer that the application runs on. The connection is
    /// closed after use.
    /// </param>
    /// <param name="timeProvider">The clock; that of the system by default.</param>
    public ManagedAccount(
        string distinguishedName,
        string userName,
        string domain,
        Func<CancellationToken, Task<LdapClient>> connect,
        TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(distinguishedName);
        ArgumentException.ThrowIfNullOrEmpty(userName);
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(connect);
        _distinguishedName = distinguishedName;
        _userName = userName;
        _domain = domain;
        _connect = connect;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// The credential to log in with, from Active Directory or from the last time it was read. Its password is random UTF-16,
    /// nearly never valid text: do not convert it.
    /// </summary>
    /// <remarks><see cref="LogOnAsync"/> also copes with a password that is changing.</remarks>
    /// <exception cref="LdapProtocolException">The entry shows no password to the account of the connection.</exception>
    public async Task<NetworkCredential> GetCredentialAsync(CancellationToken cancellationToken = default) =>
        (await GetAsync(null, cancellationToken).ConfigureAwait(false)).Candidates[0].Credential;

    /// <summary>
    /// Logs in with <paramref name="logOn"/>. When <paramref name="isRefused"/> says that its exception is about the password,
    /// tries the others that may be right: the one before, then those that a new read gives.
    /// </summary>
    /// <remarks>
    /// No password is tried twice. For an account that is refused for another reason, such as a disabled one, make
    /// <paramref name="isRefused"/> return false: each wrong password counts for the lockout policy of the domain.
    /// </remarks>
    /// <returns>What <paramref name="logOn"/> returned. When every password is refused, its last exception is thrown.</returns>
    /// <exception cref="LdapProtocolException">The entry shows no password to the account of the connection.</exception>
    public async Task<T> LogOnAsync<T>(
        Func<NetworkCredential, CancellationToken, Task<T>> logOn,
        Func<Exception, bool> isRefused,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(logOn);
        ArgumentNullException.ThrowIfNull(isRefused);
        var reading = await GetAsync(null, cancellationToken).ConfigureAwait(false);
        var untried = new Queue<Candidate>(reading.Candidates);
        var tried = new HashSet<string>();
        while (true)
        {
            var (credential, digest) = untried.Dequeue();
            try
            {
                return await logOn(credential, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (isRefused(exception))
            {
                tried.Add(digest);
                if (untried.Count == 0 && !reading.IsNew)
                {
                    try
                    {
                        reading = await GetAsync(reading.Number, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception) when (!cancellationToken.IsCancellationRequested)
                    {
                        // The refusal says more than why there is no new password.
                    }

                    // At most one more read, even when another login made this one.
                    reading = reading with { IsNew = true };
                    untried = new Queue<Candidate>(reading.Candidates.Where(c => !tried.Contains(c.Digest)));
                }

                if (untried.Count == 0)
                {
                    throw;
                }
            }
        }
    }

    public void Dispose()
    {
        _lock.Wait();
        _isDisposed = true;
        Clear();
        _lock.Release();
    }

    private void Clear()
    {
        _password?.Clear();
        _password = null;
    }

    /// <summary>The password; one other than that of the reading <paramref name="refused"/>, if there is one.</summary>
    private async Task<Reading> GetAsync(int? refused, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            var isKept = _password is not null
                && _time.GetElapsedTime(_readAt) < _password.QueryInterval
                && refused != _reads;
            if (!isKept)
            {
                await using var client = await _connect(cancellationToken).ConfigureAwait(false);

                // The intervals count from when the server answers, at the earliest.
                var readAt = _time.GetTimestamp();
                var password = await client.ReadManagedPasswordAsync(_distinguishedName, cancellationToken)
                    .ConfigureAwait(false);
                Clear();
                _password = password
                    ?? throw new LdapProtocolException("the entry shows no managed password to this account");
                _readAt = readAt;
                _reads++;
            }

            return new Reading([.. _password!.InOrder().Select(CreateCandidate)], _reads, !isKept);
        }
        finally
        {
            _lock.Release();
        }
    }

    private Candidate CreateCandidate(byte[] password)
    {
        using var secure = new SecureString();
        foreach (var unit in MemoryMarshal.Cast<byte, char>(password))
        {
            secure.AppendChar(unit);
        }

        return new Candidate(
            new NetworkCredential(_userName, secure, _domain), Convert.ToHexString(SHA256.HashData(password)));
    }

    /// <param name="Credential">What to log in with.</param>
    /// <param name="Digest">Tells passwords apart. It gives nothing away: a password is 2,032 random bits.</param>
    private sealed record Candidate(NetworkCredential Credential, string Digest);

    /// <param name="Candidates">In the order to try them; never empty.</param>
    /// <param name="Number">Which reading it is.</param>
    /// <param name="IsNew">Whether this call read it.</param>
    private sealed record Reading(IReadOnlyList<Candidate> Candidates, int Number, bool IsNew);
}
