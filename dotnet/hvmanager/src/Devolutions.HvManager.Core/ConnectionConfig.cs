using System.Net;
using System.Text.Json.Serialization;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi;
using Devolutions.IronWmi.WinRm;

namespace Devolutions.HvManager.Core;

public enum TransportKind
{
    Auto,
    WinRmHttp,
    WinRmHttps,
    WinRmCredSsp,
    Dcom,
}

public static class TransportKindExtensions
{
    public static readonly IReadOnlyList<TransportKind> All =
    [
        TransportKind.Auto,
        TransportKind.WinRmHttp,
        TransportKind.WinRmHttps,
        TransportKind.WinRmCredSsp,
        TransportKind.Dcom,
    ];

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

public enum AuthMethod
{
    Negotiate,
    Ntlm,
    Kerberos,
}

public static class AuthMethodExtensions
{
    public static readonly IReadOnlyList<AuthMethod> All =
    [
        AuthMethod.Negotiate,
        AuthMethod.Ntlm,
        AuthMethod.Kerberos,
    ];

    public static string Label(this AuthMethod auth) => auth switch
    {
        AuthMethod.Negotiate => "Negotiate (Kerberos / NTLM)",
        AuthMethod.Ntlm => "NTLM",
        AuthMethod.Kerberos => "Kerberos",
        _ => auth.ToString(),
    };

    public static SecurityPackage ToSecurityPackage(this AuthMethod auth) => auth switch
    {
        AuthMethod.Ntlm => SecurityPackage.Ntlm,
        AuthMethod.Kerberos => SecurityPackage.Kerberos,
        _ => SecurityPackage.Negotiate,
    };

    public static WinRmAuthentication ToWinRmAuth(this AuthMethod auth) => auth switch
    {
        AuthMethod.Ntlm => WinRmAuthentication.Ntlm,
        AuthMethod.Kerberos => WinRmAuthentication.Kerberos,
        _ => WinRmAuthentication.Negotiate,
    };
}

/// <summary>Saved or active connection target for a Hyper-V host. Passwords are never persisted to disk.</summary>
public sealed record ServerConnectionConfig
{
    public string Host { get; init; } = "localhost";
    public string? DisplayName { get; init; }
    public TransportKind Transport { get; init; } = TransportKind.Auto;
    public ushort? Port { get; init; }
    public AuthMethod AuthMethod { get; init; } = AuthMethod.Negotiate;
    public bool UseCurrentUser { get; init; }
    public string Username { get; init; } = "";

    [JsonIgnore]
    public string Password { get; init; } = "";

    public string? KdcUrl { get; init; }
    public bool AcceptInvalidCerts { get; init; }
    public bool AllowNtlmDelegation { get; init; }

    public string Label => !string.IsNullOrWhiteSpace(DisplayName) ? DisplayName.Trim() : Host;

    public bool IsLocal
    {
        get
        {
            var h = Host.Trim();
            return h.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                || h == "127.0.0.1"
                || h == "::1"
                || h == ".";
        }
    }

    public static ServerConnectionConfig Local()
    {
        var localName = Environment.GetEnvironmentVariable("COMPUTERNAME")
            ?? Environment.GetEnvironmentVariable("HOSTNAME")
            ?? Environment.MachineName;
        if (string.IsNullOrWhiteSpace(localName))
        {
            localName = "localhost";
        }

        return new()
        {
            Host = "localhost",
            DisplayName = localName,
            Transport = TransportKind.Auto,
            AuthMethod = AuthMethod.Negotiate,
            UseCurrentUser = OperatingSystem.IsWindows(),
        };
    }

    public static ServerConnectionConfig Remote(string host, string username, string password) => new()
    {
        Host = host,
        DisplayName = host,
        Transport = TransportKind.Auto,
        AuthMethod = AuthMethod.Negotiate,
        UseCurrentUser = false,
        Username = username,
        Password = password,
    };

    public NetworkCredential? BuildNetworkCredential()
    {
        if (UseCurrentUser)
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new InvalidOperationException(
                    "Current-user SSPI authentication is only available on Windows; provide credentials instead.");
            }

            return null;
        }

        var user = Username.Trim();
        if (string.IsNullOrEmpty(user))
        {
            throw new InvalidOperationException(
                "Username is required when not using current-user authentication.");
        }

        var slash = user.IndexOf('\\', StringComparison.Ordinal);
        return slash > 0
            ? new NetworkCredential(user[(slash + 1)..], Password, user[..slash])
            : new NetworkCredential(user, Password);
    }

    public Uri? BuildKdcUri() =>
        !string.IsNullOrWhiteSpace(KdcUrl) && Uri.TryCreate(KdcUrl.Trim(), UriKind.Absolute, out var uri)
            ? uri
            : null;

    public (WinRmOptions WinRm, WmiClientOptions Dcom) BuildWmiOptions()
    {
        var serverName = Host.Trim();
        if (string.IsNullOrEmpty(serverName))
        {
            throw new InvalidOperationException("Server hostname cannot be empty.");
        }

        var credential = BuildNetworkCredential();
        var kdc = BuildKdcUri();
        var backend = UseCurrentUser ? SecurityBackend.System : SecurityBackend.Portable;

        var useTls = Transport == TransportKind.WinRmHttps;
        var winRmAuth = Transport == TransportKind.WinRmCredSsp
            ? WinRmAuthentication.CredSsp
            : AuthMethod.ToWinRmAuth();

        var winRm = new WinRmOptions
        {
            ServerName = serverName,
            Port = Port is > 0 ? Port.Value : null,
            UseTls = useTls,
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = AcceptInvalidCerts },
            Authentication = winRmAuth,
            Credential = credential,
            UseCurrentUser = UseCurrentUser,
            Backend = winRmAuth == WinRmAuthentication.CredSsp ? SecurityBackend.Portable : backend,
            KdcUrl = kdc,
            AllowNtlmDelegation = AllowNtlmDelegation,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            RequestTimeout = TimeSpan.FromSeconds(60),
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
            ConnectTimeout = TimeSpan.FromSeconds(15),
            RequestTimeout = TimeSpan.FromSeconds(60),
        };

        return (winRm, dcom);
    }
}
