using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The credentials of an account with Windows' packages, which all the contexts that use it at the same time share. When
/// Windows acquires credentials of a user while another context of that user takes its first step, the second step of that
/// context may fail with <c>SEC_E_INVALID_TOKEN</c>.
/// </summary>
/// <remarks>Contexts that give different passwords for one user cannot share, and may still fail that way.</remarks>
[SupportedOSPlatform("windows")]
internal sealed class WindowsAccount : IDisposable
{
    private static readonly Dictionary<Key, WindowsAccount> s_accounts = [];
    private static readonly byte[] s_macKey = RandomNumberGenerator.GetBytes(HMACSHA256.HashSizeInBytes);

    private readonly Key _key;
    private int _users;

    private WindowsAccount(Key key, SafeCredentialsHandle handle)
    {
        _key = key;
        Handle = handle;
    }

    internal SafeCredentialsHandle Handle { get; }

    /// <summary>Each call takes one <see cref="Dispose"/>.</summary>
    internal static WindowsAccount Acquire(string package, string? packageList, NetworkCredential credential)
    {
        // An account does not depend on whom the thread impersonates.
        using var process = ProcessUser.Enter();
        var name = AccountName.Of(credential);
        var password = credential.Password;
        var mac = HMACSHA256.HashData(s_macKey, MemoryMarshal.AsBytes(password.AsSpan()));
        var key = new Key(package, name, Convert.ToHexString(mac));
        lock (s_accounts)
        {
            if (!s_accounts.TryGetValue(key, out var account))
            {
                account = new WindowsAccount(
                    key,
                    SspiCalls.AcquireCredentials(
                        SspiLibrary.Windows, package, name.User, name.Domain, password, packageList, null));
                s_accounts.Add(key, account);
            }

            account._users++;
            return account;
        }
    }

    public void Dispose()
    {
        lock (s_accounts)
        {
            if (--_users == 0)
            {
                s_accounts.Remove(_key);
                Handle.Dispose();
            }
        }
    }

    /// <param name="PasswordMac">With a key of this process, so that the password is not kept.</param>
    private readonly record struct Key(string Package, AccountName Name, string PasswordMac);
}
