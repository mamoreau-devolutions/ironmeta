using System.Net;
using System.Net.Security;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>
/// The exchange of a Windows login: with sspi-rs for given credentials, and with the operating system, through .NET, for the
/// current user.
/// </summary>
internal sealed class WindowsLogin : IDisposable
{
    private readonly ISecurityContext? _context;
    private readonly NegotiateAuthentication? _system;

    private WindowsLogin(ISecurityContext context) => _context = context;

    private WindowsLogin(NegotiateAuthentication system) => _system = system;

    /// <summary>
    /// Starts the exchange, trying each service principal name in turn while the KDC does not know them.
    /// </summary>
    /// <param name="certificate">The certificate of the server (DER), to bind the login to, if any.</param>
    /// <param name="binding">The same for the system's packages.</param>
    public static async ValueTask<(WindowsLogin Login, byte[] Token)> Start(
        bool async,
        SspiCredentials credentials,
        IReadOnlyList<string> servicePrincipalNames,
        byte[]? certificate,
        ChannelBinding? binding,
        ClientOptions options,
        CancellationToken cancellationToken)
    {
        for (var i = 0; ; i++)
        {
            var login = Create(credentials, servicePrincipalNames[i], certificate, binding, options);
            try
            {
                return (login, await login.Step(async, [], cancellationToken).ConfigureAwait(false));
            }
            catch (SecurityContextException e) when (
                e.Error == SecurityError.UnknownTarget && i + 1 < servicePrincipalNames.Count)
            {
                login.Dispose();
            }
            catch
            {
                login.Dispose();
                throw;
            }
        }
    }

    /// <summary>
    /// The current user (a SID) when <paramref name="credentials"/> stand for them, and null otherwise. An application that
    /// impersonates its users must not give one the connection of another.
    /// </summary>
    public static string? FindCurrentUser(SqlCredentials credentials)
    {
        if (!OperatingSystem.IsWindows() || credentials is not SqlCredentials.Integrated { Options.UseCurrentUser: true })
        {
            return null;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value;
    }

    public async ValueTask<byte[]> Step(bool async, byte[] token, CancellationToken cancellationToken)
    {
        if (_context is not null)
        {
            // A synchronous caller waits for the native library, which is synchronous too.
            var step = _context.StepAsync(token, cancellationToken);
            return (async ? await step.ConfigureAwait(false) : step.AsTask().GetAwaiter().GetResult()).Token.ToArray();
        }

        var answer = _system!.GetOutgoingBlob(token, out var status);
        return status is NegotiateAuthenticationStatusCode.Completed or NegotiateAuthenticationStatusCode.ContinueNeeded
            ? answer ?? []
            : throw new SecurityContextException(
                status == NegotiateAuthenticationStatusCode.TargetUnknown
                    ? SecurityError.UnknownTarget
                    : SecurityError.LogonDenied,
                $"the system could not authenticate the current user: {status}");
    }

    public void Dispose()
    {
        _context?.Dispose();
        _system?.Dispose();
    }

    private static WindowsLogin Create(
        SspiCredentials credentials,
        string servicePrincipalName,
        byte[]? certificate,
        ChannelBinding? binding,
        ClientOptions options)
    {
        var current = credentials.UseCurrentUser;
        if (current && (credentials.UserName.Length != 0 || credentials.Password.Length != 0))
        {
            throw new InvalidOperationException("a Windows login is for the current user or for a given account, not both");
        }

        if (!current && string.IsNullOrWhiteSpace(credentials.UserName))
        {
            throw new InvalidOperationException(
                $"a Windows login needs a user name, or {nameof(SspiCredentials.UseCurrentUser)} for the current user");
        }

        var account = new NetworkCredential(credentials.UserName, credentials.Password, credentials.Domain ?? "");
        if (current || credentials.Backend == SspiBackend.System)
        {
            if (current && credentials.Backend == SspiBackend.Portable)
            {
                throw new NotSupportedException("only the system's library can log in as the current user");
            }

            if (credentials.KdcUrl is not null)
            {
                throw new NotSupportedException("the system's library finds the KDC itself: do not give its URL");
            }

            return new WindowsLogin(new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package = credentials.Package switch
                {
                    SspiPackage.Kerberos => "Kerberos",
                    SspiPackage.Ntlm => "NTLM",
                    _ => "Negotiate",
                },
                Credential = current ? CredentialCache.DefaultNetworkCredentials : account,
                TargetName = servicePrincipalName,
                Binding = binding,
                RequiredProtectionLevel = ProtectionLevel.None,

                // What SqlClient asks for: linked servers may need the user's identity.
                AllowedImpersonationLevel = TokenImpersonationLevel.Delegation,
            }));
        }

        if (credentials.KdcProxyCertificate is not null || credentials.KdcProxyExcludeSystemRoots)
        {
            throw new NotSupportedException("the system must trust the certificate of the KDC proxy");
        }

        return new WindowsLogin(options.SecurityContextFactory.CreateClient(new ClientSecurityOptions
        {
            Package = credentials.Package switch
            {
                SspiPackage.Kerberos => SecurityPackage.Kerberos,
                SspiPackage.Ntlm => SecurityPackage.Ntlm,
                _ => SecurityPackage.Negotiate,
            },
            Credential = account,
            TargetName = servicePrincipalName,
            KdcUrl = credentials.KdcUrl is { } url ? new Uri(url) : null,
            ChannelBinding = certificate is null ? null : Certificates.ChannelBinding(certificate),
            Sign = false,
            Encrypt = false,
        }));
    }
}
