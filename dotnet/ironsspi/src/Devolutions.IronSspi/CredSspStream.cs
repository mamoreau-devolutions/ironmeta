using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.CredSsp;

namespace Devolutions.IronSspi;

/// <summary>
/// Whether the user may use the server, which it tells right after CredSSP when the client asked for that, with
/// <c>PROTOCOL_HYBRID_EX</c> (MS-RDPBCGR 2.2.10.2).
/// </summary>
public enum EarlyUserAuthorization
{
    Success = 0,
    AccessDenied = 5,
}

/// <summary>CredSSP over a TLS session, as Remote Desktop has it.</summary>
/// <remarks>
/// The session must be a full one, not resumed (<see cref="SslClientAuthenticationOptions.AllowTlsResume"/>), and must
/// not ask the client for a certificate (MS-CSSP 3.1.5). The caller sets a limit for the time, as the peer may never
/// answer.
/// </remarks>
public static class CredSspStream
{
    /// <summary>Runs <see cref="CredSspClient"/> to its end.</summary>
    /// <param name="tls">
    /// After its handshake. Its check of the certificate may accept any, unless <paramref name="allowsNtlm"/> is set:
    /// see <see cref="CredSspClient"/>.
    /// </param>
    /// <param name="security">The client side of the authentication, not started. The caller disposes it.</param>
    /// <param name="delegated">The account that the server gets; null for none.</param>
    /// <param name="allowsNtlm">
    /// <see cref="CredSspClient.AllowsNtlm"/>: only for a server whose certificate was checked, or that is known in
    /// another way.
    /// </param>
    /// <param name="cancellationToken">Cancels it. The connection is of no more use then.</param>
    /// <exception cref="SecurityContextException">
    /// The authentication failed, the server refused it, it is not the server of the TLS session, or only NTLM
    /// authenticated it.
    /// </exception>
    /// <exception cref="IOException">The connection has ended.</exception>
    public static Task AuthenticateAsClientAsync(
        SslStream tls,
        ISecurityContext security,
        NetworkCredential? delegated,
        bool allowsNtlm = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tls);
        var client = new CredSspClient(security, GetPublicKey(tls, isServer: false), delegated) { AllowsNtlm = allowsNtlm };
        return RunAsync(tls, client, cancellationToken);
    }

    /// <summary>
    /// The same with <see cref="CredSspClient.ForSmartCard"/>, which gives the server a smart card instead of an
    /// account.
    /// </summary>
    /// <param name="tls">After its handshake, whose check of the certificate may accept any.</param>
    /// <param name="security">The client side of the authentication, not started. The caller disposes it.</param>
    /// <param name="card">Where the server finds the key of the user.</param>
    /// <param name="cancellationToken">Cancels it. The connection is of no more use then.</param>
    /// <exception cref="SecurityContextException">As for an account.</exception>
    /// <exception cref="IOException">The connection has ended.</exception>
    public static Task AuthenticateAsClientWithSmartCardAsync(
        SslStream tls, ISecurityContext security, SmartCardCredential card, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tls);
        var client = CredSspClient.ForSmartCard(security, GetPublicKey(tls, isServer: false), card);
        return RunAsync(tls, client, cancellationToken);
    }

    private static async Task RunAsync(SslStream tls, CredSspClient client, CancellationToken cancellationToken)
    {
        var step = await client.StepAsync(default, cancellationToken).ConfigureAwait(false);
        await WriteAsync(tls, step.Token, cancellationToken).ConfigureAwait(false);
        while (!step.IsComplete)
        {
            var message = await ReadAsync(tls, cancellationToken).ConfigureAwait(false);
            step = await client.StepAsync(message, cancellationToken).ConfigureAwait(false);
            await WriteAsync(tls, step.Token, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Runs <see cref="CredSspServer"/> to its end, and tells the client when it is refused.</summary>
    /// <param name="tls">After its handshake.</param>
    /// <param name="security">The server side of the authentication, not started. The caller disposes it.</param>
    /// <param name="cancellationToken">Cancels it. The connection is of no more use then.</param>
    /// <returns>What <see cref="CredSspServer.Credential"/> has.</returns>
    /// <exception cref="SecurityContextException">
    /// The authentication failed, or the client is not that of the TLS session.
    /// </exception>
    /// <exception cref="IOException">The connection has ended.</exception>
    public static async Task<NetworkCredential?> AuthenticateAsServerAsync(
        SslStream tls, ISecurityContext security, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tls);
        var server = new CredSspServer(security, GetPublicKey(tls, isServer: true));
        while (true)
        {
            var message = await ReadAsync(tls, cancellationToken).ConfigureAwait(false);
            SecurityStep step;
            try
            {
                step = await server.StepAsync(message, cancellationToken).ConfigureAwait(false);
            }
            catch (SecurityContextException)
            {
                try
                {
                    await WriteAsync(tls, server.Refusal, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e) when (e is IOException or OperationCanceledException)
                {
                    // The reason of the refusal is what counts.
                }

                throw;
            }

            if (step.IsComplete)
            {
                return server.Credential;
            }

            await WriteAsync(tls, step.Token, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Reads what the server tells after CredSSP.</summary>
    /// <exception cref="WireFormatException">It is something else.</exception>
    public static async Task<EarlyUserAuthorization> ReadAuthorizationAsync(
        Stream tls, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tls);
        var message = new byte[sizeof(int)];
        await tls.ReadExactlyAsync(message, cancellationToken).ConfigureAwait(false);
        var result = (EarlyUserAuthorization)BinaryPrimitives.ReadInt32LittleEndian(message);
        return result is EarlyUserAuthorization.Success or EarlyUserAuthorization.AccessDenied
            ? result
            : throw new WireFormatException("the server gave an unknown answer for whether the user may use it");
    }

    /// <summary>Writes what the server tells after CredSSP.</summary>
    public static Task WriteAuthorizationAsync(
        Stream tls, EarlyUserAuthorization result, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tls);
        var message = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(message, (int)result);
        return WriteAsync(tls, message, cancellationToken);
    }

    private static byte[] GetPublicKey(SslStream tls, bool isServer)
    {
        if (!tls.IsAuthenticated || tls.IsServer != isServer)
        {
            throw new InvalidOperationException(
                tls.IsAuthenticated ? "this is the other side of the TLS session" : "the TLS handshake is still to come");
        }

        return (isServer ? tls.LocalCertificate : tls.RemoteCertificate)?.GetPublicKey()
            ?? throw new InvalidOperationException("the server has no certificate");
    }

    private static async Task<byte[]> ReadAsync(SslStream tls, CancellationToken cancellationToken)
    {
        var message = new byte[2];
        await tls.ReadExactlyAsync(message, cancellationToken).ConfigureAwait(false);
        int length;
        while (!CredSspMessage.TryGetLength(message, out length))
        {
            await ExtendAsync(message.Length + 1).ConfigureAwait(false);
        }

        // What follows is not of CredSSP.
        await ExtendAsync(length).ConfigureAwait(false);
        return message;

        ValueTask ExtendAsync(int size)
        {
            var start = message.Length;
            Array.Resize(ref message, size);
            return tls.ReadExactlyAsync(message.AsMemory(start), cancellationToken);
        }
    }

    /// <summary>In one piece: Windows wants a whole message in a record.</summary>
    private static async Task WriteAsync(Stream tls, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        await tls.WriteAsync(message, cancellationToken).ConfigureAwait(false);
        await tls.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
