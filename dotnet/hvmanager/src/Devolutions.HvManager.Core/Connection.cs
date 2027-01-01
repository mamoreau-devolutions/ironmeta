using System.Net;
using System.Text;
using System.Text.Json.Serialization;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi;
using Devolutions.IronWmi.WinRm;

namespace Devolutions.HvManager.Core;

/// <summary>Transport protocol used to reach the Hyper-V host's WMI namespace (<c>root\virtualization\v2</c>).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<TransportKind>))]
public enum TransportKind
{
    /// <summary>Try WinRM (HTTP 5985 with message encryption) first, then fall back to DCOM (port 135).</summary>
    Auto,

    /// <summary>WS-Management over HTTP (port 5985) with SPNEGO/NTLM/Kerberos message encryption.</summary>
    WinRmHttp,

    /// <summary>WS-Management over HTTPS (port 5986) using TLS.</summary>
    WinRmHttps,

    /// <summary>WS-Management over HTTP with CredSSP credential delegation.</summary>
    WinRmCredSsp,

    /// <summary>Classic WMI over DCOM / MS-RPC (port 135 + dynamic endpoint).</summary>
    Dcom,
}

/// <summary>Authentication mechanism for WMI connections.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<AuthMethod>))]
public enum AuthMethod
{
    /// <summary>SPNEGO Negotiate (Kerberos when available, otherwise NTLM).</summary>
    Negotiate,

    /// <summary>NTLM authentication.</summary>
    Ntlm,

    /// <summary>Kerberos authentication.</summary>
    Kerberos,
}

public static class TransportKinds
{
    /// <summary>All transport options in UI display order.</summary>
    public static IReadOnlyList<TransportKind> All { get; } =
        [TransportKind.Auto, TransportKind.WinRmHttp, TransportKind.WinRmHttps, TransportKind.WinRmCredSsp, TransportKind.Dcom];

    /// <summary>Human-readable label shown in dialogs and status bars.</summary>
    public static string Label(this TransportKind kind) => kind switch
    {
        TransportKind.Auto => "Automatic (WinRM / DCOM)",
        TransportKind.WinRmHttp => "WinRM (HTTP 5985)",
        TransportKind.WinRmHttps => "WinRM (HTTPS 5986)",
        TransportKind.WinRmCredSsp => "WinRM (CredSSP)",
        TransportKind.Dcom => "DCOM (RPC 135)",
        _ => kind.ToString(),
    };
}

public static class AuthMethods
{
    public static IReadOnlyList<AuthMethod> All { get; } = [AuthMethod.Negotiate, AuthMethod.Ntlm, AuthMethod.Kerberos];

    public static string Label(this AuthMethod method) => method switch
    {
        AuthMethod.Negotiate => "Negotiate (Kerberos / NTLM)",
        AuthMethod.Ntlm => "NTLM",
        AuthMethod.Kerberos => "Kerberos",
        _ => method.ToString(),
    };

    internal static SecurityPackage ToSecurityPackage(this AuthMethod method) => method switch
    {
        AuthMethod.Ntlm => SecurityPackage.Ntlm,
        AuthMethod.Kerberos => SecurityPackage.Kerberos,
        _ => SecurityPackage.Negotiate,
    };

    internal static WinRmAuthentication ToWinRm(this AuthMethod method) => method switch
    {
        AuthMethod.Ntlm => WinRmAuthentication.Ntlm,
        AuthMethod.Kerberos => WinRmAuthentication.Kerberos,
        _ => WinRmAuthentication.Negotiate,
    };
}

/// <summary>
/// Saved or active connection target for a Hyper-V host. <see cref="Password"/> is never persisted to disk nor shown by
/// <see cref="object.ToString"/>.
/// </summary>
public sealed record ServerConnectionConfig
{
    /// <summary>The limits of the Rust <c>ironwmi::Timeouts::default()</c>.</summary>
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Hostname, FQDN, IP address, or <c>localhost</c>.</summary>
    public required string Host { get; init; }

    /// <summary>Optional custom display label in the server tree.</summary>
    public string? DisplayName { get; init; }

    /// <summary>Preferred WMI transport.</summary>
    public TransportKind Transport { get; init; }

    /// <summary>Optional custom port override (0 or null uses the transport default: 5985 / 5986 / 135).</summary>
    public ushort? Port { get; init; }

    /// <summary>Authentication package.</summary>
    public AuthMethod AuthMethod { get; init; }

    /// <summary>Authenticate with the current OS user token (Windows SSPI) without specifying a password.</summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>Explicit username (<c>DOMAIN\user</c>, <c>user@domain.com</c>, or local <c>user</c>).</summary>
    public string Username { get; init; } = "";

    /// <summary>Explicit password (in memory only; never written to disk).</summary>
    [JsonIgnore]
    public string Password { get; init; } = "";

    /// <summary>Optional KDC URL (<c>tcp://dc:88</c> or <c>https://gateway/KdcProxy</c>) for cross-platform Kerberos.</summary>
    public string? KdcUrl { get; init; }

    /// <summary>Allow invalid/self-signed certificates when using WinRM HTTPS.</summary>
    public bool AcceptInvalidCerts { get; init; }

    /// <summary>Allow NTLM credential delegation when using CredSSP.</summary>
    public bool AllowNtlmDelegation { get; init; }

    /// <summary>Label shown in the server navigation tree.</summary>
    [JsonIgnore]
    public string Label => string.IsNullOrWhiteSpace(DisplayName) ? Host : DisplayName;

    /// <summary>Normalized host string with optional port suffix.</summary>
    [JsonIgnore]
    public string HostWithPort => Port is > 0 && !Host.Contains(':', StringComparison.Ordinal) ? $"{Host}:{Port}" : Host;

    /// <summary>Whether this configuration targets the local loopback machine.</summary>
    [JsonIgnore]
    public bool IsLocal
    {
        get
        {
            var h = Host.Trim();
            return h.Equals("localhost", StringComparison.OrdinalIgnoreCase) || h is "127.0.0.1" or "::1" or ".";
        }
    }

    /// <summary>A default configuration targeting the local machine using the current OS user.</summary>
    public static ServerConnectionConfig Local()
    {
        var localName = Environment.GetEnvironmentVariable("COMPUTERNAME")
            ?? Environment.GetEnvironmentVariable("HOSTNAME")
            ?? "localhost";
        return new()
        {
            Host = "localhost",
            DisplayName = localName,
            UseCurrentUser = OperatingSystem.IsWindows(),
        };
    }

    /// <summary>A configuration targeting a remote Hyper-V host with explicit credentials.</summary>
    public static ServerConnectionConfig Remote(string host, string username, string password) => new()
    {
        Host = host,
        DisplayName = host,
        Username = username,
        Password = password,
    };

    /// <summary>The same credentials and transport for another host, such as the other side of a replication.</summary>
    public ServerConnectionConfig ForHost(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        return this with { Host = host.Trim(), DisplayName = host.Trim() };
    }

    /// <summary>The credential of the account; null for the current user.</summary>
    /// <exception cref="HvException"><see cref="HvErrorKind.InvalidInput"/>: no user, or the current user outside Windows.</exception>
    public NetworkCredential? ToCredential()
    {
        if (UseCurrentUser)
        {
            if (!OperatingSystem.IsWindows())
            {
                throw HvException.InvalidInput(
                    "Current-user SSPI authentication is only available on Windows; provide credentials instead.");
            }

            return null;
        }

        var user = Username.Trim();
        if (user.Length == 0)
        {
            throw HvException.InvalidInput("Username is required when not using current-user authentication.");
        }

        var slash = user.IndexOf('\\', StringComparison.Ordinal);
        return slash > 0
            ? new NetworkCredential(user[(slash + 1)..], Password, user[..slash])
            : new NetworkCredential(user, Password);
    }

    /// <summary>
    /// How to reach the WinRM and DCOM services of the host: the Rust <c>winrm_connector</c> and <c>DcomClient</c>. For
    /// <see cref="TransportKind.Dcom"/>, the WinRM options are those of <see cref="TransportKind.Auto"/>.
    /// </summary>
    internal (WinRmOptions WinRm, WmiClientOptions Dcom) ToWmiOptions()
    {
        var serverName = Host.Trim();
        if (serverName.Length == 0)
        {
            throw HvException.InvalidInput("Enter the name of the host.");
        }

        var credential = ToCredential();
        var kdc = string.IsNullOrWhiteSpace(KdcUrl) ? null : new Uri(KdcUrl.Trim());
        var backend = UseCurrentUser ? SecurityBackend.System : SecurityBackend.Portable;
        var authentication = Transport == TransportKind.WinRmCredSsp ? WinRmAuthentication.CredSsp : AuthMethod.ToWinRm();
        var winRm = new WinRmOptions
        {
            ServerName = serverName,
            Port = Transport != TransportKind.Dcom && Port is > 0 ? Port.Value : null,
            UseTls = Transport == TransportKind.WinRmHttps,
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = AcceptInvalidCerts },
            Authentication = authentication,
            Credential = credential,
            UseCurrentUser = UseCurrentUser,
            Backend = authentication == WinRmAuthentication.CredSsp ? SecurityBackend.Portable : backend,
            KdcUrl = kdc,
            AllowNtlmDelegation = AllowNtlmDelegation,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            ConnectTimeout = ConnectTimeout,
            RequestTimeout = RequestTimeout,
        };
        var dcom = new WmiClientOptions
        {
            ServerName = serverName,
            ResolverPort = Transport == TransportKind.Dcom && Port is > 0 ? Port.Value : 135,
            Authentication = AuthMethod.ToSecurityPackage(),
            Credential = credential,
            UseCurrentUser = UseCurrentUser,
            Backend = backend,
            KdcUrl = kdc,
            Namespace = HyperVManager.Namespace,
            ConnectTimeout = ConnectTimeout,
            RequestTimeout = RequestTimeout,
        };
        return (winRm, dcom);
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append($"Host = {Host}, DisplayName = {DisplayName}, Transport = {Transport}, Port = {Port}, ")
            .Append($"AuthMethod = {AuthMethod}, UseCurrentUser = {UseCurrentUser}, Username = {Username}, ")
            .Append($"KdcUrl = {KdcUrl}, AcceptInvalidCerts = {AcceptInvalidCerts}, AllowNtlmDelegation = {AllowNtlmDelegation}");
        return true;
    }
}
