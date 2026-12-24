using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>
/// The exchange of a Windows login: with <see cref="ClientOptions.SecurityContextFactory"/>, with
/// <see cref="ClientOptions.SspiContextProvider"/>, or, for the current user
/// outside of Windows, with the operating system through .NET.
/// </summary>
internal sealed class WindowsLogin : IDisposable
{
    private readonly ISecurityContext? _context;
    private readonly X509Certificate2Collection? _authorities;
    private readonly NegotiateAuthentication? _system;
    private readonly SqlCredentials? _credentials;
    private readonly SspiContextProvider? _provider;
    private readonly SspiAuthenticationParameters? _parameters;

    private WindowsLogin(ISecurityContext context, X509Certificate2Collection? authorities) =>
        (_context, _authorities) = (context, authorities);

    private WindowsLogin(NegotiateAuthentication system) => _system = system;

    private WindowsLogin(SqlCredentials credentials, SspiContextProvider provider, SspiAuthenticationParameters parameters) =>
        (_credentials, _provider, _parameters) = (credentials, provider, parameters);

    /// <summary>
    /// Starts the exchange, trying each service principal name in turn while the KDC does not know them.
    /// </summary>
    /// <param name="certificate">The certificate of the server (DER), to bind the login to, if any.</param>
    /// <param name="binding">The same for .NET.</param>
    public static async ValueTask<(WindowsLogin Login, byte[] Token)> Start(
        bool async,
        SqlConfig config,
        IReadOnlyList<string> servicePrincipalNames,
        byte[]? certificate,
        ChannelBinding? binding,
        ClientOptions options,
        CancellationToken cancellationToken)
    {
        var credentials = ((SqlCredentials.Integrated)config.Credentials).Options;
        for (var i = 0; ; i++)
        {
            var name = servicePrincipalNames[i];
            var login = CurrentUser.Run(config.Credentials, () => Create(config, name, certificate, binding, options));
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

    public async ValueTask<byte[]> Step(bool async, byte[] token, CancellationToken cancellationToken)
    {
        if (_context is not null)
        {
            // A synchronous caller waits for the native library, which is synchronous too.
            var step = _context.StepAsync(token, cancellationToken);
            return (async ? await step.ConfigureAwait(false) : step.AsTask().GetAwaiter().GetResult()).Token.ToArray();
        }

        if (_provider is not null)
        {
            var writer = new ArrayBufferWriter<byte>();
            bool found;
            try
            {
                found = CurrentUser.Run(_credentials!, () => _provider.Generate(token, writer, _parameters!));
            }
            catch (Exception e) when (e is not SecurityContextException)
            {
                throw new SecurityContextException(SecurityError.LogonDenied, e.Message, innerException: e);
            }

            return found
                ? writer.WrittenSpan.ToArray()
                : throw new SecurityContextException(SecurityError.UnknownTarget, "the application has no context for the server");
        }

        var answer = _system!.GetOutgoingBlob(token, out var status);
        return status is NegotiateAuthenticationStatusCode.Completed or NegotiateAuthenticationStatusCode.ContinueNeeded
            ? answer ?? []
            : throw new SecurityContextException(
                status == NegotiateAuthenticationStatusCode.TargetUnknown
                    ? SecurityError.UnknownTarget
                    : SecurityError.LogonDenied,
                Describe(status));
    }

    /// <summary>What went wrong for the current user of Linux or macOS.</summary>
    private static string Describe(NegotiateAuthenticationStatusCode status) => status switch
    {
        NegotiateAuthenticationStatusCode.UnknownCredentials or NegotiateAuthenticationStatusCode.CredentialsExpired =>
            $"the current user has no valid Kerberos ticket: get one with kinit ({status})",

        // GSSAPI knows more, and .NET does not tell.
        NegotiateAuthenticationStatusCode.GenericFailure =>
            "the system could not authenticate the current user: there may be no Kerberos ticket, which kinit gets, or none "
            + $"for this server ({status})",
        _ => $"the system could not authenticate the current user: {status}",
    };

    public void Dispose()
    {
        _context?.Dispose();
        DisposeAll(_authorities);
        _system?.Dispose();
    }

    private static WindowsLogin Create(
        SqlConfig config,
        string servicePrincipalName,
        byte[]? certificate,
        ChannelBinding? binding,
        ClientOptions options)
    {
        var credentials = ((SqlCredentials.Integrated)config.Credentials).Options;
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

        if (options.SspiContextProvider is { } provider)
        {
            if (credentials.KdcUrl is not null)
            {
                throw new NotSupportedException("an SspiContextProvider finds the KDC itself: do not give its URL");
            }

            return new WindowsLogin(config.Credentials, provider, new SspiAuthenticationParameters(config.Host, servicePrincipalName)
            {
                UserId = current ? null
                    : string.IsNullOrEmpty(credentials.Domain) ? credentials.UserName
                    : $@"{credentials.Domain}\{credentials.UserName}",
                Password = current ? null : credentials.Password,
                DatabaseName = config.Database,
            });
        }

        if (current && credentials.Backend == SecurityBackend.Portable)
        {
            throw new NotSupportedException("only the system's library can log in as the current user");
        }

        var isSystem = current || credentials.Backend == SecurityBackend.System;
        if (isSystem && credentials.KdcUrl is not null)
        {
            throw new NotSupportedException("the system's library finds the KDC itself: do not give its URL");
        }

        if (current && !OperatingSystem.IsWindows())
        {
            return new WindowsLogin(new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package = credentials.Package switch
                {
                    SspiPackage.Kerberos => "Kerberos",
                    SspiPackage.Ntlm => "NTLM",
                    _ => "Negotiate",
                },
                Credential = CredentialCache.DefaultNetworkCredentials,
                TargetName = servicePrincipalName,
                Binding = binding,
                RequiredProtectionLevel = ProtectionLevel.None,

                // What SqlClient asks for: linked servers may need the user's identity.
                AllowedImpersonationLevel = TokenImpersonationLevel.Delegation,
            }));
        }

        if (!isSystem && credentials.KdcProxyExcludeSystemRoots)
        {
            throw new NotSupportedException("the system's roots are always trusted for the KDC proxy");
        }

        X509Certificate2Collection? authorities =
            !isSystem && credentials.KdcProxyCertificate is { } path ? [Tls.LoadCertificate(path)] : null;
        try
        {
            var context = options.SecurityContextFactory.CreateClient(new ClientSecurityOptions
            {
                Package = credentials.Package switch
                {
                    SspiPackage.Kerberos => SecurityPackage.Kerberos,
                    SspiPackage.Ntlm => SecurityPackage.Ntlm,
                    _ => SecurityPackage.Negotiate,
                },
                Backend = credentials.Backend,
                Credential = current
                    ? null
                    : new NetworkCredential(credentials.UserName, credentials.Password, credentials.Domain ?? ""),
                UseCurrentUser = current,

                // What SqlClient asks for: linked servers may need the user's identity.
                Delegate = isSystem,
                TargetName = servicePrincipalName,
                KdcUrl = credentials.KdcUrl is { } url ? new Uri(url) : null,
                KdcCertificateAuthorities = authorities,
                ChannelBinding = certificate is null ? null : Certificates.ChannelBinding(certificate),
                Sign = false,
                Encrypt = false,
            });
            return new WindowsLogin(context, authorities);
        }
        catch
        {
            DisposeAll(authorities);
            throw;
        }
    }

    private static void DisposeAll(X509Certificate2Collection? certificates)
    {
        foreach (var certificate in certificates ?? [])
        {
            certificate.Dispose();
        }
    }
}
