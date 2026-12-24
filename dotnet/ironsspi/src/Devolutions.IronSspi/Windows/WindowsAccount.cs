using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Windows;

/// <summary>
/// The credentials of an account with Windows' packages, which all the contexts that use it at the same time share.
/// </summary>
/// <remarks>
/// When Windows acquires credentials of a user while a context of that user takes its first step, the second step of
/// that context may fail with <c>SEC_E_INVALID_TOKEN</c>: with NTLM, in the same process, whatever the package and the
/// password of the others are. So the two never happen at the same time. This cannot reach other libraries that give
/// the same user to Windows, such as <see cref="System.Net.Security.NegotiateAuthentication"/>, and they can break the
/// credentials for as long as anybody has them: <see cref="StopSharing"/> then keeps them from other contexts.
/// </remarks>
[SupportedOSPlatform("windows")]
internal sealed class WindowsAccount : IDisposable
{
    /// <summary>For the two dictionaries, and what they have. Nothing waits for Windows with it.</summary>
    private static readonly object s_lock = new();
    private static readonly Dictionary<Key, Shared> s_accounts = [];
    private static readonly Dictionary<AccountName, Gate> s_gates = [];
    private static readonly byte[] s_macKey = RandomNumberGenerator.GetBytes(HMACSHA256.HashSizeInBytes);

    private readonly Key _key;
    private readonly Gate _gate;
    private readonly string? _packageList;
    private readonly string _password;
    private Shared? _shared;
    private bool _isDisposed;

    /// <summary>
    /// Asks Windows for nothing yet: <see cref="Acquire"/> may have to wait, which a constructor should not.
    /// </summary>
    /// <param name="kdcProxy">Its name for Windows, or null: see <see cref="WindowsKdcProxy"/>.</param>
    internal WindowsAccount(
        string package, string? packageList, NetworkCredential credential, string? kdcProxy = null)
    {
        var name = AccountName.Of(credential);
        if (name.User.Length == 0)
        {
            // Windows would take the current user.
            throw new ArgumentException("the credential has no user name", nameof(credential));
        }

        _password = credential.Password;
        _packageList = packageList;
        var mac = HMACSHA256.HashData(s_macKey, MemoryMarshal.AsBytes(_password.AsSpan()));
        _key = new Key(package, name, Convert.ToHexString(mac), kdcProxy);
        _gate = EnterGate(name);
    }

    /// <summary>After <see cref="Acquire"/>.</summary>
    internal SafeCredentialsHandle Credentials
    {
        get
        {
            lock (s_lock)
            {
                ObjectDisposedException.ThrowIf(_isDisposed, this);
                return _shared!.Credentials;
            }
        }
    }

    /// <summary>
    /// Takes the credentials of another context, or asks Windows for them, once. That may wait for the first steps of
    /// contexts that give the user with another package or password.
    /// </summary>
    internal void Acquire()
    {
        if (TryShare())
        {
            return;
        }

        _gate.Lock.EnterWriteLock();
        try
        {
            if (!TryShare())
            {
                Share(SecurityPackages.AcquireAccount(_key.Package, _packageList, _key.Name, _password, _key.KdcProxy));
            }
        }
        finally
        {
            _gate.Lock.ExitWriteLock();
        }
    }

    /// <summary>Takes the first step of a context, while nobody acquires credentials of the user.</summary>
    internal T TakeFirstStep<T>(Func<T> step)
    {
        _gate.Lock.EnterReadLock();
        try
        {
            return step();
        }
        finally
        {
            _gate.Lock.ExitReadLock();
        }
    }

    /// <summary>
    /// Leaves the credentials to the contexts that have them already: the next one asks Windows for others.
    /// </summary>
    internal void StopSharing()
    {
        lock (s_lock)
        {
            Forget(_shared);
        }
    }

    public void Dispose()
    {
        lock (s_lock)
        {
            if (_isDisposed)
            {
                return;
            }

            _isDisposed = true;
            if (_shared is { } shared && --shared.Users == 0)
            {
                Forget(shared);
                shared.Credentials.Dispose();
            }

            _shared = null;
            if (--_gate.Users == 0)
            {
                _ = s_gates.Remove(_gate.Name);
            }
        }
    }

    /// <summary>Under the lock. By now, the key may be that of other credentials, which stay.</summary>
    private void Forget(Shared? shared)
    {
        if (shared is not null && s_accounts.TryGetValue(_key, out var current) && ReferenceEquals(current, shared))
        {
            _ = s_accounts.Remove(_key);
        }
    }

    private bool TryShare()
    {
        lock (s_lock)
        {
            // A step that was given up goes on, and must not take what nobody would release.
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (!s_accounts.TryGetValue(_key, out var shared))
            {
                return false;
            }

            shared.Users++;
            _shared = shared;
            return true;
        }
    }

    private void Share(SafeCredentialsHandle credentials)
    {
        lock (s_lock)
        {
            if (!_isDisposed)
            {
                _shared = new Shared(credentials) { Users = 1 };
                s_accounts.Add(_key, _shared);
                return;
            }
        }

        credentials.Dispose();
        throw new ObjectDisposedException(nameof(WindowsAccount));
    }

    private static Gate EnterGate(AccountName name)
    {
        // To Windows, the case makes no difference.
        name = new AccountName(WindowsCapitals.ToUpper(name.User), WindowsCapitals.ToUpper(name.Domain));
        lock (s_lock)
        {
            if (!s_gates.TryGetValue(name, out var gate))
            {
                gate = new Gate(name);
                s_gates.Add(name, gate);
            }

            gate.Users++;
            return gate;
        }
    }

    /// <param name="PasswordMac">With a key of this process, so that the password is not kept.</param>
    private readonly record struct Key(
        string Package, AccountName Name, string PasswordMac, string? KdcProxy);

    private sealed class Shared(SafeCredentialsHandle credentials)
    {
        internal SafeCredentialsHandle Credentials => credentials;

        internal int Users { get; set; }
    }

    /// <summary>What the contexts of one user have in common, whatever their credentials are.</summary>
    private sealed class Gate(AccountName name)
    {
        internal AccountName Name => name;

        /// <summary>
        /// Not disposed: a step that was given up may still have it. It has nothing that needs to be.
        /// </summary>
        internal ReaderWriterLockSlim Lock { get; } = new();

        internal int Users { get; set; }
    }
}
