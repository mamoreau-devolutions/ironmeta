using System.Globalization;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;

namespace Devolutions.IronPosh.Automation;

/// <summary>
/// Runspaces of PowerShell itself over WinRM: takes the place of <see cref="WSManConnectionInfo"/>, without the WinRM client
/// of Windows, on any system.
/// </summary>
/// <remarks>
/// <see cref="Options"/> has everything. The properties that PowerShell has for all connections show, and change, the same
/// settings. <see cref="RunspaceConnectionInfo.UICulture"/> is the culture of scripts, for messages, numbers and dates
/// alike; <see cref="RunspaceConnectionInfo.Culture"/> is not used. They start as
/// <see cref="WinRmShellOptions.Locale"/> says, and not as the culture of this computer.
/// </remarks>
public sealed class WinRmConnectionInfo : TransportConnectionInfo
{
    private WinRmShellOptions _options;

    public WinRmConnectionInfo(WinRmShellOptions options)
        : base((options ?? throw new ArgumentNullException(nameof(options))).Connection.ServerName)
    {
        _options = options;
        OpenTimeout = Milliseconds(options.OpenTimeout);
        OperationTimeout = Milliseconds(options.OperationTimeout);
        IdleTimeout = options.IdleTimeout is { } idle ? Milliseconds(idle) : -1;
        UICulture = Culture = CultureInfo.GetCultureInfo(options.Locale);
    }

    /// <summary>
    /// The server, the account and the connections. Allow two connections more than the pool has runspaces, unless a tunnel
    /// allows one only. <see cref="WinRmOptions.Backend"/> of the connection, the security library, stays as it is when
    /// <see cref="Credential"/> changes: by default it is that of Windows for the current user, and the portable one for an account.
    /// </summary>
    public WinRmShellOptions Options => _options with
    {
        Connection = _options.Connection with { ServerName = ComputerName },
        OpenTimeout = Time(OpenTimeout),
        OperationTimeout = Time(OperationTimeout),
        IdleTimeout = IdleTimeout > 0 ? Time(IdleTimeout) : null,
        Locale = UICulture.Name.Length > 0 ? UICulture.Name : _options.Locale,
    };

    internal override bool IsOfWhoOpens => _options.Connection.UseCurrentUser;

    /// <summary>
    /// Null for the current Windows user: the one of the thread that opens the runspace or the pool, for the whole session.
    /// </summary>
    public override PSCredential? Credential
    {
        get => _options.Connection.Credential is { UserName.Length: > 0 } credential
            ? new PSCredential(
                credential.Domain.Length > 0 ? $"{credential.Domain}\\{credential.UserName}" : credential.UserName,
                credential.SecurePassword)
            : null;
        set => _options = _options with
        {
            Connection = _options.Connection with
            {
                Credential = value?.GetNetworkCredential(),
                UseCurrentUser = value is null,
            },
        };
    }

    /// <summary>How the client authenticates. NTLM alone, which PowerShell has no name for, shows as Negotiate.</summary>
    /// <exception cref="NotSupportedException">Digest, or a value that is not there.</exception>
    public override AuthenticationMechanism AuthenticationMechanism
    {
        get => _options.Connection.Authentication switch
        {
            WinRmAuthentication.Kerberos => AuthenticationMechanism.Kerberos,
            WinRmAuthentication.Basic => AuthenticationMechanism.Basic,
            WinRmAuthentication.CredSsp => AuthenticationMechanism.Credssp,
            _ => AuthenticationMechanism.Negotiate,
        };
        set => _options = _options with
        {
            Connection = _options.Connection with
            {
                Authentication = value switch
                {
                    AuthenticationMechanism.Default or AuthenticationMechanism.Negotiate => WinRmAuthentication.Negotiate,
                    AuthenticationMechanism.Kerberos => WinRmAuthentication.Kerberos,
                    AuthenticationMechanism.Basic => WinRmAuthentication.Basic,
                    AuthenticationMechanism.Credssp => WinRmAuthentication.CredSsp,
                    _ => throw new NotSupportedException($"IronPosh does not authenticate with {value}"),
                },
            },
        };
    }

    protected internal override IPsrpTransport CreateTransport() => new WinRmShellTransport(Options);

    public override RunspaceConnectionInfo Clone()
    {
        var copy = new WinRmConnectionInfo(Options);
        CopyTo(copy);
        return copy;
    }

    private static int Milliseconds(TimeSpan time) => (int)Math.Min(time.TotalMilliseconds, int.MaxValue);

    /// <summary>PowerShell writes 0 or less for no limit.</summary>
    private static TimeSpan Time(int milliseconds) => milliseconds <= 0
        ? TimeSpan.FromDays(1)
        : TimeSpan.FromMilliseconds(Math.Clamp(milliseconds, 1000, 86_400_000));
}
