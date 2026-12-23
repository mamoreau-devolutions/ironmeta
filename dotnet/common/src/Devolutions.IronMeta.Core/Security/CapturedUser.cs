using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The Windows user of a thread, kept to create security contexts later as the same user, on any thread. A client that
/// authenticates more than once with <see cref="ClientSecurityOptions.UseCurrentUser"/> captures the user when it first
/// connects: an impersonation does not reach a timer, a callback or a loop that started before it, where a new context would
/// be that of the process's own user.
/// </summary>
/// <remarks>
/// <para>
/// Two are equal when they are of the same logon session, which is what Windows keeps credentials for: one account may have
/// several, with different credentials for the network. The comparison also works once they are disposed, so that they can be
/// part of the key of a pool. Windows does not give the identifier of a session again before it restarts.
/// </para>
/// <para>All members can be used from several threads at once.</para>
/// </remarks>
/// <example>
/// <code>
/// // When the client connects:
/// _user = options.UseCurrentUser ? CapturedUser.Capture() : null;
///
/// // For each context, also much later:
/// var context = _user?.CreateClient(factory, options) ?? factory.CreateClient(options);
///
/// // When the client closes:
/// _user?.Dispose();
/// </code>
/// </example>
public sealed partial class CapturedUser : IDisposable, IEquatable<CapturedUser>
{
    private const int TokenStatistics = 10;

    private readonly WindowsIdentity _identity;
    private readonly ulong _logonSession;
    private volatile bool _disposed;

    [SupportedOSPlatform("windows")]
    private CapturedUser(WindowsIdentity identity)
    {
        _identity = identity;
        _logonSession = GetLogonSession(identity);
    }

    /// <summary>Captures the user of this thread: the one it impersonates, or that of the process.</summary>
    /// <exception cref="PlatformNotSupportedException">
    /// This is not Windows: Linux, macOS and the others have no current user to authenticate as.
    /// </exception>
    public static CapturedUser Capture()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("only Windows can authenticate as its current user");
        }

        var identity = WindowsIdentity.GetCurrent();
        try
        {
            return new CapturedUser(identity);
        }
        catch
        {
            identity.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Creates a context with <paramref name="factory"/>, as this user when <paramref name="options"/> ask for the current
    /// one, whoever this thread's user is. Other options go to the factory as they are.
    /// </summary>
    /// <remarks>The context keeps the user: it stays valid when this object is disposed.</remarks>
    /// <exception cref="ObjectDisposedException">This object was disposed, whatever the options ask for.</exception>
    public ISecurityContext CreateClient(ISecurityContextFactory factory, ClientSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(factory);
        ArgumentNullException.ThrowIfNull(options);
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!options.UseCurrentUser)
        {
            return factory.CreateClient(options);
        }

        if (!OperatingSystem.IsWindows())
        {
            // Never so: there is no instance elsewhere.
            throw new PlatformNotSupportedException("only Windows can authenticate as its current user");
        }

        // The thread has its own user back at the end.
        using var process = ProcessUser.Enter();
        var token = _identity.AccessToken;
        return ProcessUser.RunApart(_ => OperatingSystem.IsWindows()
            ? WindowsIdentity.RunImpersonated(token, () => factory.CreateClient(options))
            : throw new PlatformNotSupportedException());
    }

    /// <summary>Whether both are of the same logon session.</summary>
    public bool Equals(CapturedUser? other) => other is not null && _logonSession == other._logonSession;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as CapturedUser);

    /// <inheritdoc/>
    public override int GetHashCode() => _logonSession.GetHashCode();

    /// <summary>Lets go of the user. The contexts that were created stay valid.</summary>
    public void Dispose()
    {
        _disposed = true;
        if (OperatingSystem.IsWindows())
        {
            _identity.Dispose();
        }
    }

    [SupportedOSPlatform("windows")]
    private static ulong GetLogonSession(WindowsIdentity identity)
    {
        if (!GetTokenInformation(
            identity.AccessToken,
            TokenStatistics,
            out var statistics,
            Marshal.SizeOf<TokenStatisticsData>(),
            out _))
        {
            throw new Win32Exception();
        }

        return statistics.LogonSession;
    }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(
        SafeHandle token, int kind, out TokenStatisticsData data, int size, out int needed);

    /// <summary>The start of TOKEN_STATISTICS, with its size: its fields are 4 bytes each, or pairs of 4.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 4, Size = 56)]
    private struct TokenStatisticsData
    {
        public ulong Token;
        public ulong LogonSession;
    }
}
