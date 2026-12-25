using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Proxy;

/// <summary>
/// A proxy for Active Directory Web Services, with credentials of its own for the server. A client logs on to the proxy with
/// NTLM or Kerberos. The proxy opens a session of its own to the same service of the server, and sends there what
/// <see cref="AdwsRules"/> lets through.
/// </summary>
public sealed class AdwsProxy
{
    private const string EndpointNotFound = "http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound";
    private static readonly TimeSpan LastWrite = TimeSpan.FromSeconds(5);

    public AdwsProxy(AdwsProxyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Options = options;
    }

    public AdwsProxyOptions Options { get; }

    /// <summary>
    /// Serves the clients of a listener that was started, until canceled. What ends a connection goes to
    /// <see cref="AdwsProxyOptions.OnFailure"/>.
    /// </summary>
    public Task ListenAsync(TcpListener listener, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        return Listening.RunAsync(listener, ServeAsync, Options.OnFailure, cancellationToken);
    }

    /// <summary>
    /// Serves one connection of a client until it ends, and disposes it. The client is let in only once the server has accepted
    /// the credentials of the proxy.
    /// </summary>
    /// <exception cref="AuthenticationException">The client, or the proxy at the server, is not accepted.</exception>
    /// <exception cref="LdapResultException"><see cref="AdwsProxyOptions.Authorize"/> refused the client.</exception>
    /// <exception cref="TimeoutException">The client or the server took too long.</exception>
    /// <exception cref="WireFormatException">One of them does not follow the protocol.</exception>
    public async Task ServeAsync(Stream client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        await using var owned = client.ConfigureAwait(false);
        using var opening = new AdwsServerOpening(CreateAcceptor(), Options.MaxMessage);
        var last = await LogOnAsync(client, opening, cancellationToken).ConfigureAwait(false);
        if (last is null)
        {
            return;
        }

        var service = AdwsServices.OfAddress(opening.Via);
        AdwsSession? session = null;
        try
        {
            if (service is not null)
            {
                session = await OpenAsync(client, opening, service.Value, cancellationToken).ConfigureAwait(false);
            }

            using var channel = await FinishAsync(client, opening, last, cancellationToken).ConfigureAwait(false);
            if (session is null)
            {
                var fault = channel.Record(FramingRecordType.Fault, Encoding.UTF8.GetBytes(EndpointNotFound));
                await SendAsync(client, fault, LastWrite, cancellationToken).ConfigureAwait(false);
                return;
            }

            await RelayAsync(client, channel, session, service!.Value, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (session is not null)
            {
                await session.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private static async Task<byte[]> ReceiveAsync(
        Stream client,
        TimeSpan? limit,
        CancellationToken cancellationToken)
    {
        var received = new byte[0x4000];
        var count = await WithinAsync(
            client,
            limit,
            async token => await client.ReadAsync(received, token).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
        return count > 0
            ? received[..count]
            : throw new LdapConnectionClosedException("the client closed the connection");
    }

    private static async Task SendAsync(
        Stream client,
        ReadOnlyMemory<byte> bytes,
        TimeSpan? limit,
        CancellationToken cancellationToken) => await WithinAsync(
            client,
            limit,
            async token =>
            {
                await client.WriteAsync(bytes, token).ConfigureAwait(false);
                await client.FlushAsync(token).ConfigureAwait(false);
                return true;
            },
            cancellationToken).ConfigureAwait(false);

    private static async Task<T> WithinAsync<T>(
        Stream client,
        TimeSpan? limit,
        Func<CancellationToken, Task<T>> work,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(limit ?? Timeout.InfiniteTimeSpan);
        try
        {
            // Some streams do not cancel their reads.
            await using var closing = timeout.Token.Register(client.Dispose).ConfigureAwait(false);
            return await work(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e)
            when (e is IOException or ObjectDisposedException or OperationCanceledException && timeout.IsCancellationRequested)
        {
            throw cancellationToken.IsCancellationRequested
                ? new OperationCanceledException("the proxy stopped", e, cancellationToken)
                : new TimeoutException("the client took too long", e);
        }
    }

    private Acceptor CreateAcceptor() => Acceptor.Spnego(
        new ServerSecurityOptions
        {
            Accounts = Options.ClientAccounts,
            KerberosKey = Options.KerberosKey,
            NetBiosDomainName = Options.NetBiosDomainName,
            NetBiosComputerName = Options.NetBiosComputerName,
        },
        Options.SecurityContextFactory);

    /// <summary>
    /// Goes on until the client is known: gives the last bytes of the logon, which it does not have yet; null when it left.
    /// </summary>
    private async Task<byte[]?> LogOnAsync(
        Stream client,
        AdwsServerOpening opening,
        CancellationToken cancellationToken)
    {
        var limit = Options.InitialReceiveTimeout;
        try
        {
            while (true)
            {
                var step = await opening.AdvanceAsync(cancellationToken).ConfigureAwait(false);
                if (opening.Client is not null)
                {
                    return step.ToSend;
                }

                if (step.ToSend.Length > 0)
                {
                    await SendAsync(client, step.ToSend, limit, cancellationToken).ConfigureAwait(false);
                }

                if (step.NeedsMore)
                {
                    opening.Receive(await ReceiveAsync(client, limit, cancellationToken).ConfigureAwait(false));
                }
            }
        }
        catch (LdapConnectionClosedException)
        {
            return null;
        }
        catch (Exception e) when (AdwsServerOpening.Refusal(e) is { Length: > 0 } refusal)
        {
            await SendAsync(client, refusal, LastWrite, cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<AdwsSession> OpenAsync(
        Stream client,
        AdwsServerOpening opening,
        AdwsService service,
        CancellationToken cancellationToken)
    {
        try
        {
            var accepted = opening.Client!;
            var method = accepted.PackageName.Equals("Kerberos", StringComparison.OrdinalIgnoreCase)
                ? ClientAuthenticationMethod.Kerberos
                : ClientAuthenticationMethod.Ntlm;
            var identity = new ClientIdentity(method, accepted.Account, accepted.Domain);
            if (!opening.HasAccount)
            {
                throw new AuthenticationException("the client has no account at the proxy");
            }

            var upstream = Options.Upstream;
            if (Options.Authorize is { } authorize
                && await authorize(identity, cancellationToken).ConfigureAwait(false) is { } credentials)
            {
                upstream = upstream with { Credentials = credentials };
            }

            var address = service.GetAddress(upstream.ServerName, upstream.Port);
            return await AdwsSession.OpenAsync(upstream, address, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            var refusal = AdwsServerOpening.Refusal(new AuthenticationException());
            await SendAsync(client, refusal, LastWrite, cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<AdwsChannel> FinishAsync(
        Stream client,
        AdwsServerOpening opening,
        byte[] last,
        CancellationToken cancellationToken)
    {
        var limit = Options.InitialReceiveTimeout;
        await SendAsync(client, last, limit, cancellationToken).ConfigureAwait(false);
        while (true)
        {
            var step = await opening.AdvanceAsync(cancellationToken).ConfigureAwait(false);
            if (step.ToSend.Length > 0)
            {
                await SendAsync(client, step.ToSend, limit, cancellationToken).ConfigureAwait(false);
            }

            if (step.Channel is not null)
            {
                return step.Channel;
            }

            if (step.NeedsMore)
            {
                opening.Receive(await ReceiveAsync(client, limit, cancellationToken).ConfigureAwait(false));
            }
        }
    }

    private async Task RelayAsync(
        Stream client,
        AdwsChannel channel,
        AdwsSession session,
        AdwsService service,
        CancellationToken cancellationToken)
    {
        var upstream = Options.Upstream;
        var rules = new AdwsRules(Options.Policy, service, service.GetAddress(upstream.ServerName, upstream.Port));
        while (true)
        {
            AdwsIncoming incoming;
            while (!channel.TryRead(out incoming))
            {
                channel.Receive(await ReceiveAsync(client, Options.MaxIdleTime, cancellationToken).ConfigureAwait(false));
            }

            switch (incoming.Record.Type)
            {
                case FramingRecordType.SizedEnvelope:
                    var request = incoming.Message!;
                    var answer = rules.Check(request);
                    if (answer is null)
                    {
                        (answer, _) = await session
                            .ExchangeAsync(request, upstream.OperationTimeout, cancellationToken).ConfigureAwait(false);
                        rules.Clean(answer);
                    }

                    var bytes = channel.Message(answer);
                    await SendAsync(client, bytes, Options.MaxIdleTime, cancellationToken).ConfigureAwait(false);
                    break;
                case FramingRecordType.End:
                    var end = channel.Record(FramingRecordType.End);
                    await SendAsync(client, end, LastWrite, cancellationToken).ConfigureAwait(false);
                    return;
                default:
                    throw new WireFormatException($"unexpected record {incoming.Record.Type}");
            }
        }
    }
}
