using System.Security.Cryptography;

namespace Devolutions.IronSql.Server;

/// <summary>Does what a <see cref="ServerAcceptor"/> says.</summary>
internal static class ServerLogin
{
    /// <summary>Runs the connection sequence; null when the client left, or is not to be served.</summary>
    /// <param name="acceptor">The sequence.</param>
    /// <param name="transport">The connection.</param>
    /// <param name="packets">Where the client's packets are read from: the connection, or what reads it ahead.</param>
    /// <param name="writer">Sends packets on the connection.</param>
    /// <param name="certificate">The certificate for TLS; null without one.</param>
    /// <param name="authenticate">Decides on a login.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public static async ValueTask<LoginInfo?> RunAsync(
        ServerAcceptor acceptor,
        ServerTransport transport,
        IPacketStream packets,
        PacketWriter writer,
        ServerCertificate? certificate,
        Func<LoginRequest, CancellationToken, ValueTask<LoginDecision>> authenticate,
        CancellationToken cancellationToken)
    {
        var step = acceptor.Step();
        while (true)
        {
            switch (step)
            {
                case AcceptorStep.Receive:
                    var message = await Framing.ReadMessageAsync(
                        packets,
                        ServerAcceptor.MaxLoginMessageLength,
                        acceptor.TlsEndsAfterFirstPacket ? transport.DisableTls : null,
                        cancellationToken).ConfigureAwait(false);
                    if (message is null)
                    {
                        return null;
                    }

                    step = acceptor.Step(message.Type, message.Payload);
                    CryptographicOperations.ZeroMemory(message.Payload);
                    continue;
                case AcceptorStep.Send send:
                    await writer.WriteAsync(send.Type, send.Payload, isLast: true, cancellationToken)
                        .ConfigureAwait(false);
                    break;
                case AcceptorStep.TlsHandshake:
                    await transport.AcceptTlsAsync(certificate, inPreLogin: true, cancellationToken)
                        .ConfigureAwait(false);
                    break;
                case AcceptorStep.DisableTls:
                    transport.DisableTls();
                    break;
                case AcceptorStep.Authenticate request:
                    acceptor.Decide(await authenticate(request.Request, cancellationToken).ConfigureAwait(false));
                    break;
                case AcceptorStep.Close:
                    await transport.CloseAsync(cancellationToken).ConfigureAwait(false);
                    return null;
                case AcceptorStep.Accepted accepted:
                    return accepted.Info;
            }

            step = acceptor.Step();
        }
    }
}
