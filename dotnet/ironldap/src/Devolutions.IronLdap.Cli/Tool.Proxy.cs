using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;

namespace Devolutions.IronLdap.Cli;

internal sealed partial class Tool
{
    /// <summary>An LDAP proxy in front of the URL's server, until interrupted.</summary>
    private async Task ProxyAsync(Arguments args, CancellationToken cancellationToken)
    {
        TokenAuthenticator? authenticator = null;
        if (args.Inject)
        {
            if (args.Client.Authentication == LdapAuthentication.Anonymous)
            {
                throw new UsageException("--inject needs the proxy's own credentials (-u)");
            }

            var token = Variable("IRONLDAP_PROXY_TOKEN");
            authenticator = string.IsNullOrEmpty(token)
                ? throw new ToolException("--inject needs $IRONLDAP_PROXY_TOKEN")
                : new TokenAuthenticator(Encoding.UTF8.GetBytes(token));
        }

        // Traffic under a SASL security layer passes the relay unseen, rules or not: with rules, refuse it. Clients
        // then bind over TLS, or without a layer. Credential injection ends the binds, and sees all.
        var proxy = new LdapProxy(new LdapProxyOptions
        {
            Upstream = args.Client,
            // Without the root, which clients have: on Windows, .NET installs what it gets in the user's store.
            Certificate = args.ProxyCertificate is { } chain
                ? SslStreamCertificateContext.Create(
                    chain[0],
                    [.. chain.Skip(1).Where(c => !c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData))],
                    offline: true)
                : null,
            AllowSaslLayer = args.Inject || args.Policy.IsEmpty,
            OnFailure = error => Log($"error: {Describe(error)}"),
        });
        using var listener = new TcpListener(await ResolveAsync(args.Listen ?? "127.0.0.1:3890", cancellationToken));
        listener.Start();
        await ReportAsync($"listening on {listener.LocalEndpoint}");
        await proxy.ListenAsync(listener, ServeAsync, cancellationToken);

        async Task ServeAsync(Stream client, CancellationToken token)
        {
            var peer = ((NetworkStream)client).Socket.RemoteEndPoint;
            IMessageFilter filter = args.IsVerbose
                ? new LoggingFilter(args.Policy, line => Log($"{peer} {line}"))
                : args.Policy;
            try
            {
                await (authenticator is null
                    ? proxy.RelayAsync(client, filter, cancellationToken: token)
                    : proxy.TerminateAsync(client, authenticator, filter, cancellationToken: token));
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Log($"{peer}: {Describe(e)}");
            }
        }
    }

    /// <summary>A proxy for Active Directory Web Services in front of the URL's server, until interrupted.</summary>
    private async Task AdwsProxyAsync(Arguments args, CancellationToken cancellationToken)
    {
        var credentials = args.SaslCredentials
            ?? throw new UsageException("adws-proxy needs the proxy's own credentials (-u), for NTLM or Kerberos");
        var token = Variable("IRONLDAP_PROXY_TOKEN");
        if (string.IsNullOrEmpty(token))
        {
            throw new ToolException("adws-proxy needs $IRONLDAP_PROXY_TOKEN");
        }

        const string Name = "PROXY";
        var proxy = new AdwsProxy(new AdwsProxyOptions
        {
            Upstream = new AdwsClientOptions
            {
                ServerName = args.Client.ServerName,
                Port = args.Url.Port ?? AdwsClientOptions.DefaultPort,
                Credentials = credentials,
                Connector = args.Client.Connector,
            },
            ClientAccounts = [new NetworkCredential("proxy", token, Name)],
            NetBiosDomainName = Name,
            NetBiosComputerName = Name,
            Policy = args.Policy,
            OnFailure = error => Log($"error: {Describe(error)}"),
        });
        var listen = args.Listen ?? $"127.0.0.1:{AdwsClientOptions.DefaultPort}";
        using var listener = new TcpListener(await ResolveAsync(listen, cancellationToken));
        listener.Start();
        await ReportAsync($"listening on {listener.LocalEndpoint}");
        await proxy.ListenAsync(listener, cancellationToken);
    }

    private static async Task<IPEndPoint> ResolveAsync(string address, CancellationToken cancellationToken)
    {
        var colon = address.LastIndexOf(':');
        if (colon <= 0
            || !ushort.TryParse(address[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port))
        {
            throw new UsageException($"--listen: \"{address}\" is not <address>:<port>");
        }

        var host = address[..colon];
        if (!IPAddress.TryParse(host, out var ip))
        {
            ip = (await Dns.GetHostAddressesAsync(host, cancellationToken))[0];
        }

        return new IPEndPoint(ip, port);
    }

    /// <summary>Writes a line of the proxy's log. Its connections share it.</summary>
    private void Log(string line)
    {
        lock (Error)
        {
            Error.WriteLine(line);
        }
    }

    /// <summary>Accepts the simple binds, of any name, whose password is a token.</summary>
    private sealed class TokenAuthenticator(byte[] token) : LdapProxyAuthenticator
    {
        public override ValueTask AuthenticateAsync(
            string name,
            ReadOnlyMemory<byte> password,
            CancellationToken cancellationToken) =>
            CryptographicOperations.FixedTimeEquals(password.Span, token)
                ? ValueTask.CompletedTask
                : throw Refuse(ResultCode.InvalidCredentials, "wrong proxy token");
    }

    /// <summary>Logs each message, and what the rules make of it.</summary>
    private sealed class LoggingFilter(IMessageFilter rules, Action<string> log) : IMessageFilter
    {
        public Verdict Filter(Direction direction, LdapMessage message)
        {
            var verdict = rules.Filter(direction, message);
            var fate = verdict switch
            {
                Verdict.Rewrite => " (rewritten)",
                Verdict.Deny { Result.ResultCode: var code } => $" (denied: {code})",
                _ when verdict == Verdict.Drop => " (dropped)",
                _ when verdict == Verdict.Disconnect => " (disconnected)",
                _ => "",
            };
            var arrow = direction == Direction.ClientToServer ? "->" : "<-";
            log($"{arrow} {message.MessageId} {message.ProtocolOp.Name}{fate}");
            return verdict;
        }
    }
}
