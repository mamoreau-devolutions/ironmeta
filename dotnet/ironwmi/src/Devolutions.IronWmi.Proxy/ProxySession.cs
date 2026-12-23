using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Proxy;

/// <summary>The requests of one client connection, and its connection to the server.</summary>
internal sealed class ProxySession(WinRmProxy proxy, ClientIdentity client) : IWinRmSession
{
    /// <summary>How long the server may take to answer after the operation timeout of the request.</summary>
    private static readonly TimeSpan TimeoutMargin = TimeSpan.FromSeconds(30);

    /// <summary>The longest operation timeout followed.</summary>
    private static readonly TimeSpan MaxTimeout = TimeSpan.FromDays(1);

    private WinRmTransport? _server;

    public async Task<string> RespondAsync(string envelope, CancellationToken cancellationToken)
    {
        RequestInfo request;
        try
        {
            request = RequestInfo.Parse(envelope);
        }
        catch (WsManException e)
        {
            return Inspect.FaultEnvelope("", Unreadable(e.Message));
        }

        if (EnvelopeCheck.Problem(envelope) is { } problem)
        {
            return Inspect.FaultEnvelope(request.MessageId, Unreadable(problem));
        }

        switch (proxy.Policy.Decide(client, request, envelope))
        {
            case Decision.Denied denied:
                return Deny(request, denied.Reason);
            case Decision.Rewritten rewritten:
                envelope = rewritten.Envelope;
                break;
            default:
                break;
        }

        if (_server is null)
        {
            WinRmTransport? server = null;
            try
            {
                if (await proxy.Upstream(client, cancellationToken).ConfigureAwait(false) is not { } options)
                {
                    return Deny(request, "no server for this user");
                }

                server = new WinRmTransport(options);
                await server.ConnectAsync(cancellationToken).ConfigureAwait(false);
                _server = server;
            }
            catch (Exception e) when (!cancellationToken.IsCancellationRequested)
            {
                return Fail(request, "the proxy cannot reach the server", e);
            }
            finally
            {
                if (_server is null && server is not null)
                {
                    await server.DisposeAsync().ConfigureAwait(false);
                }
            }
        }

        string response;
        try
        {
            envelope = Inspect.ReplaceText(envelope, ["Header", "To"], _server.Endpoint) ?? envelope;
            response = await _server.SendAsync(envelope, TimeoutOf(envelope), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            return Fail(request, "the server did not answer", e);
        }

        return proxy.Policy.FilterResponse(client, request, response);
    }

    public ValueTask DisposeAsync() => _server?.DisposeAsync() ?? ValueTask.CompletedTask;

    /// <summary>
    /// The time to wait for the server: a request may ask for an operation timeout longer than the one of the options.
    /// </summary>
    private TimeSpan TimeoutOf(string envelope)
    {
        var timeout = _server!.Options.RequestTimeout;
        if (Xml.Parse(envelope).Path("Header", "OperationTimeout") is { } element
            && Request.ParseDuration(element.Text) is { } ms)
        {
            var asked = TimeSpan.FromMilliseconds(Math.Min(ms, MaxTimeout.TotalMilliseconds)) + TimeoutMargin;
            return asked > timeout ? asked : timeout;
        }

        return timeout;
    }

    private static Fault Unreadable(string reason) => new()
    {
        Code = "s:Sender",
        Subcode = "w:SchemaValidationError",
        Reason = $"unreadable request: {reason}",
    };

    private string Deny(RequestInfo request, string reason)
    {
        proxy.OnDenied?.Invoke(client, request, reason);
        return Inspect.FaultEnvelope(request.MessageId, Inspect.AccessDenied(reason));
    }

    private string Fail(RequestInfo request, string reason, Exception e)
    {
        proxy.OnFailure?.Invoke(client, e);
        return Inspect.FaultEnvelope(request.MessageId, new Fault
        {
            Code = "s:Receiver",
            Subcode = "w:InternalError",
            Reason = reason,
        });
    }
}
