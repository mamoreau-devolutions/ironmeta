using System.Threading.Channels;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Proxy;

/// <summary>A pipe that the client opened on a share of type <see cref="ShareType.Pipe"/>.</summary>
/// <param name="Name">The name as the client opened it, before the filter changed it.</param>
/// <param name="User">
/// The account the client authenticated as: <c>DOMAIN\user</c> when it has a domain.
/// </param>
public sealed record PipeOpen(string Name, string User);

/// <summary>
/// Decides which named pipes the proxy serves itself, instead of relaying what goes through them.
/// </summary>
public interface IPipeInterceptor
{
    /// <summary>
    /// Called at most once per open, with the first bytes that the client writes (a WRITE, or the input of
    /// <c>FSCTL_PIPE_TRANSCEIVE</c>) and that the filter let through. Null: the pipe is relayed. It must not block, and
    /// may be called for several pipes at once. When it throws, nothing goes to the server and the client gets
    /// <c>STATUS_PIPE_BROKEN</c>.
    /// </summary>
    PipeService? Intercept(PipeOpen open, ReadOnlySpan<byte> first);
}

/// <summary>
/// Serves a pipe between its client and the pipe that the client's CREATE opened on the server.
/// </summary>
/// <remarks>
/// It must end when the client is gone (<see cref="ClientPipe.ReceiveAsync"/> gives null). When it returns or throws
/// first, the client reads the messages that are left, then gets <c>STATUS_PIPE_BROKEN</c>. What it throws is not
/// reported: log it here.
/// </remarks>
/// <param name="client">The client's end.</param>
/// <param name="server">
/// The server's pipe, of which <c>SmbSession.Borrow</c> makes a file. The handle is closed on the server when the
/// client closes its own, and its tree and session are shared with the client's other requests.
/// </param>
/// <param name="cancellationToken">
/// Cancelled when the service has not ended a second after its client: it must end then. The proxy waits a few seconds
/// more for one that does not, then goes on without it.
/// </param>
public delegate Task PipeService(ClientPipe client, LentOpen server, CancellationToken cancellationToken);

/// <summary>
/// The client's end of a pipe that a <see cref="PipeService"/> serves. One task may receive while another sends.
/// </summary>
public sealed class ClientPipe
{
    private readonly ChannelReader<byte[]> _incoming;
    private readonly ChannelWriter<byte[]> _outgoing;

    internal ClientPipe(ChannelReader<byte[]> incoming, ChannelWriter<byte[]> outgoing)
    {
        _incoming = incoming;
        _outgoing = outgoing;
    }

    /// <summary>
    /// The bytes of the client's next write, the first one included; null once the client is gone. Its writes wait
    /// while this is not called. A call that is cancelled loses none.
    /// </summary>
    public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        while (await _incoming.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_incoming.TryRead(out var data))
            {
                return data;
            }
        }

        return null;
    }

    /// <summary>
    /// Sends one message, which the client reads in parts if it is larger than its reads. Waits while the client does
    /// not read those before; <see langword="false"/> once it is gone. An empty message is not sent.
    /// </summary>
    /// <param name="message">The message, copied.</param>
    /// <param name="cancellationToken">Gives up; the message is not sent.</param>
    public async ValueTask<bool> SendAsync(
        ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
    {
        if (message.IsEmpty)
        {
            return true;
        }

        try
        {
            await _outgoing.WriteAsync(message.ToArray(), cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (ChannelClosedException)
        {
            return false;
        }
    }
}
