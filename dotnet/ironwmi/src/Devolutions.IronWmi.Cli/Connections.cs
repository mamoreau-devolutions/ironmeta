using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.WinRm;

namespace Devolutions.IronWmi.Cli;

/// <summary>The options of the clients, from the command line.</summary>
internal static class Connections
{
    /// <param name="args">The command line.</param>
    /// <param name="log">Where <c>--verbose</c> writes.</param>
    public static WmiClientOptions Dcom(Arguments args, TextWriter log)
    {
        // host:port names the endpoint mapper's port.
        var (host, port) = (args.Host, 0);
        if (host.Split(':') is [var name, var number])
        {
            (host, port) = (name, ParsePort(number) ?? throw new ToolException($"bad port in {args.Host}"));
        }

        var kdc = Kdc(args);
        if (kdc?.Scheme == Uri.UriSchemeHttps && args.KdcAuthority is not null && args.Package != SecurityPackage.Ntlm)
        {
            throw new ToolException(
                "--kdc-ca is not supported over DCOM: have the system trust the certificate of the KDC proxy");
        }

        var options = new WmiClientOptions
        {
            ServerName = host,
            Connector = Connector(args, log),
            Authentication = args.Package,
            Credential = args.Credential,
            KdcUrl = kdc,
            Namespace = args.Namespace,
            Context = Context(args),

            // A query or a method may take long; Ctrl+C ends it.
            RequestTimeout = Timeout.InfiniteTimeSpan,
        };
        return port == 0 ? options : options with { ResolverPort = port };
    }

    /// <inheritdoc cref="Dcom"/>
    public static WinRmOptions WinRm(Arguments args, TextWriter log)
    {
        var isTls = args.Transport == Transport.Https;
        var (host, port) = SplitHost(args.Host);
        var authorities = args is { Authority: { } authority, IsInsecure: false } && isTls
            ? Certificates(authority, "CA certificate")
            : null;
        if (isTls && authorities is null && !args.IsInsecure)
        {
            throw new ToolException("https needs --ca <file> or --insecure");
        }

        // Without a CA of its own, the KDC proxy is trusted as the server is.
        var kdcAuthorities = args.KdcAuthority is { } kdcAuthority
            ? Certificates(kdcAuthority, "CA certificate of the KDC proxy")
            : authorities;
        return new WinRmOptions
        {
            ServerName = host,
            Port = port,
            UseTls = isTls,
            TlsOptions = new WinRmTlsOptions
            {
                TrustServerCertificate = args.IsInsecure,
                CertificateAuthorities = authorities,
                ExcludeSystemRoots = true,
            },
            Connector = Connector(args, log),
            SecurityContextFactory = kdcAuthorities is null
                ? SspiSecurityContextFactory.Instance
                : new KdcAuthorities(kdcAuthorities),
            Authentication = args.Package switch
            {
                _ when args.Transport == Transport.CredSsp => WinRmAuthentication.CredSsp,
                SecurityPackage.Ntlm => WinRmAuthentication.Ntlm,
                SecurityPackage.Kerberos => WinRmAuthentication.Kerberos,
                _ => WinRmAuthentication.Negotiate,
            },
            Credential = args.Credential,
            KdcUrl = Kdc(args),
        };
    }

    /// <summary>
    /// The host and port of <c>host:port</c> or <c>[::1]:port</c>; an IPv6 address without brackets has no port.
    /// </summary>
    internal static (string Host, int? Port) SplitHost(string host)
    {
        int? port = null;
        var colon = host.LastIndexOf(':');
        if (colon > 0
            && (host[colon - 1] == ']' || host.IndexOf(':', StringComparison.Ordinal) == colon)
            && ParsePort(host[(colon + 1)..]) is { } number)
        {
            (host, port) = (host[..colon], number);
        }

        return (host is ['[', .. var address, ']'] ? address : host, port);
    }

    private static int? ParsePort(string text) => ushort.TryParse(
        text,
        System.Globalization.NumberStyles.None,
        System.Globalization.CultureInfo.InvariantCulture,
        out var port) ? port : null;

    private static IStreamConnector Connector(Arguments args, TextWriter log) =>
        args.IsVerbose ? new LoggingConnector(log) : TcpStreamConnector.Instance;

    /// <summary>The message leaves the URL out: that of a gateway has a token in it.</summary>
    private static Uri? Kdc(Arguments args) => args.Kdc is not { } url ? null
        : Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri
        : throw new ToolException("the value of --kdc is not a URL");

    private static WbemContext? Context(Arguments args)
    {
        if (args.Context.Count == 0)
        {
            return null;
        }

        var context = new WbemContext();
        foreach (var (name, value) in args.Context)
        {
            context.Set(name, value);
        }

        return context;
    }

    /// <summary>The certificates of a file: PEM, or one in DER.</summary>
    private static X509Certificate2Collection Certificates(byte[] file, string what)
    {
        var certificates = new X509Certificate2Collection();
        try
        {
            if (file.AsSpan().StartsWith("-----BEGIN"u8))
            {
                certificates.ImportFromPem(Encoding.UTF8.GetString(file));
            }
            else
            {
                certificates.Add(X509CertificateLoader.LoadCertificate(file));
            }
        }
        catch (CryptographicException e)
        {
            throw new ToolException($"{what}: {e.Message}");
        }

        return certificates.Count > 0 ? certificates : throw new ToolException($"{what}: no certificate in the file");
    }

    /// <summary>Connects over TCP, and says so.</summary>
    private sealed class LoggingConnector(TextWriter log) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            await log.WriteAsync($"connecting to {host}, port {port}\n");
            var connected = await TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken);
            await log.WriteAsync($"connected to {host}, port {port}\n");
            return connected;
        }
    }

    /// <summary>Trusts more authorities for a KDC proxy.</summary>
    private sealed class KdcAuthorities(X509Certificate2Collection authorities) : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) =>
            SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
            {
                Package = options.Package,
                Credential = options.Credential,
                UseCurrentUser = options.UseCurrentUser,
                TargetName = options.TargetName,
                KdcUrl = options.KdcUrl,
                KdcCertificateAuthorities = authorities,
                ChannelBinding = options.ChannelBinding,
                Sign = options.Sign,
                Encrypt = options.Encrypt,
                DceStyle = options.DceStyle,
            });

        public ISecurityContext CreateServer(ServerSecurityOptions options) =>
            SspiSecurityContextFactory.Instance.CreateServer(options);
    }
}
