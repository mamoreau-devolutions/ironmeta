using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// An account of a context with Windows' packages. The contexts that use the same credentials at the same time share their
/// handle, so that there are few acquisitions, which <see cref="AccountGate"/> keeps away from the first steps.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsAccount : IDisposable
{
    /// <summary>The handles in use, which this also locks.</summary>
    private static readonly Dictionary<Key, Shared> s_handles = [];
    private static readonly byte[] s_macKey = RandomNumberGenerator.GetBytes(HMACSHA256.HashSizeInBytes);

    private readonly Key _key;
    private readonly string? _packageList;
    private string? _password;
    private Shared? _shared;
    private bool _disposed;

    /// <param name="kdcProxy">Its name for Windows, or null: see <see cref="WindowsKdcProxy"/>.</param>
    internal WindowsAccount(string package, string? packageList, NetworkCredential credential, string? kdcProxy = null)
    {
        _password = credential.Password;
        _packageList = packageList;
        var mac = HMACSHA256.HashData(s_macKey, MemoryMarshal.AsBytes(_password.AsSpan()));
        _key = new Key(package, AccountName.Of(credential), Convert.ToHexString(mac), kdcProxy);
    }

    /// <summary>After <see cref="EnterFirstStepAsync"/>.</summary>
    internal SafeCredentialsHandle Handle
    {
        get
        {
            lock (s_handles)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _shared!.Handle;
            }
        }
    }

    /// <summary>
    /// Acquires the credentials if no other context has them, and waits for the turn of the first step, which disposing the
    /// result ends.
    /// </summary>
    internal async ValueTask<IDisposable> EnterFirstStepAsync(CancellationToken cancellationToken)
    {
        if (!TryShare())
        {
            using (await AccountGate.EnterAsync(_key.Name, acquires: true, cancellationToken).ConfigureAwait(false))
            {
                // Another context may have acquired them in the meantime.
                if (!TryShare())
                {
                    Acquire();
                }
            }
        }

        _password = null;
        return await AccountGate.EnterAsync(_key.Name, acquires: false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Leaves the handle to the contexts that have it: the next one acquires another. Those who acquire credentials of the user
    /// without <see cref="AccountGate"/>, such as <see cref="System.Net.Security.NegotiateAuthentication"/>, can break a handle
    /// for as long as it is open.
    /// </summary>
    internal void StopSharing()
    {
        lock (s_handles)
        {
            Forget(_shared);
        }
    }

    public void Dispose()
    {
        lock (s_handles)
        {
            _disposed = true;
            if (_shared is { } shared && --shared.Users == 0)
            {
                Forget(shared);
                shared.Handle.Dispose();
            }

            _shared = null;
        }
    }

    /// <summary>Under the lock. The handle of the key may be another one by now, which stays.</summary>
    private void Forget(Shared? shared)
    {
        if (shared is not null && s_handles.TryGetValue(_key, out var current) && current == shared)
        {
            s_handles.Remove(_key);
        }
    }

    private bool TryShare()
    {
        lock (s_handles)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!s_handles.TryGetValue(_key, out var shared))
            {
                return false;
            }

            shared.Users++;
            _shared = shared;
            return true;
        }
    }

    /// <summary>Not under the lock, which is for all the accounts: the turn of this one keeps the others of the key away.</summary>
    private void Acquire()
    {
        // An account does not depend on whom the thread impersonates.
        using var process = ProcessUser.Enter();
        var handle = SspiCalls.AcquireCredentials(
            SspiLibrary.Windows, _key.Package, _key.Name.User, _key.Name.Domain, _password!, _packageList, null);
        try
        {
            if (_key.KdcProxy is not null)
            {
                SspiCalls.SetKdcProxy(handle, _key.KdcProxy);
            }
        }
        catch
        {
            handle.Dispose();
            throw;
        }

        lock (s_handles)
        {
            if (!_disposed)
            {
                _shared = new Shared(handle) { Users = 1 };
                s_handles.Add(_key, _shared);
                return;
            }
        }

        handle.Dispose();
        throw new ObjectDisposedException(nameof(WindowsAccount));
    }

    /// <param name="PasswordMac">With a key of this process, so that the password is not kept.</param>
    private readonly record struct Key(string Package, AccountName Name, string PasswordMac, string? KdcProxy);

    private sealed class Shared(SafeCredentialsHandle handle)
    {
        internal SafeCredentialsHandle Handle => handle;

        internal int Users { get; set; }
    }
}
