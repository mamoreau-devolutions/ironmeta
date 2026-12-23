using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.CredSsp;

/// <summary>
/// The server side of CredSSP (MS-CSSP), without I/O: it authenticates the client inside a TLS session, proves that it
/// is the server of that session, and gets the account and the password of the user.
/// </summary>
/// <remarks>Not thread-safe. Once a step has failed, this is of no more use: close the connection.</remarks>
public sealed class CredSspServer
{
    private readonly TlsBinding _binding;
    private State _state;

    /// <param name="security">The server side of the authentication, not started. The caller disposes it.</param>
    /// <param name="publicKey">
    /// That of the server's own certificate in the TLS session, as <c>X509Certificate.GetPublicKey</c> has it.
    /// </param>
    /// <exception cref="ArgumentException">The authentication has started, or there is no key.</exception>
    public CredSspServer(ISecurityContext security, ReadOnlySpan<byte> publicKey) =>
        _binding = CredSspClient.Bind(security, publicKey);

    private enum State
    {
        Authenticating,

        /// <summary>The client is authenticated, and is to prove that it is the one of the TLS session.</summary>
        Proving,

        /// <summary>The client is to give the account.</summary>
        Delegating,

        Complete,

        /// <summary>A step has failed, or is running.</summary>
        Unusable,
    }

    /// <summary>Whether the client has given everything. There is no message to send then.</summary>
    public bool IsComplete => _state == State.Complete;

    /// <summary>
    /// What the client gave in the end; null when it gave none, as in the Restricted Admin mode of Remote Desktop.
    /// </summary>
    /// <remarks>
    /// Nothing has checked it, and it can be another account than the one that
    /// <see cref="ISecurityContext.ClientName"/> tells, which is the one that authenticated.
    /// </remarks>
    public NetworkCredential? Credential { get; private set; }

    /// <summary>
    /// After a step that failed: the message that tells the client, to send before the connection is closed.
    /// </summary>
    public ReadOnlyMemory<byte> Refusal { get; private set; }

    /// <summary>Processes a message of the client, and returns the answer to send.</summary>
    /// <exception cref="SecurityContextException">
    /// The authentication failed, or the client is not that of the TLS session. <see cref="Refusal"/> is the answer.
    /// </exception>
    public async ValueTask<SecurityStep> StepAsync(
        ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
    {
        if (_state is State.Complete or State.Unusable)
        {
            throw new InvalidOperationException(
                IsComplete ? "the exchange is already complete" : "the exchange has failed or is in use");
        }

        var state = _state;
        _state = State.Unusable;
        try
        {
            var request = TsRequest.Decode(message);
            _binding.CheckVersion(request.Version);
            if (state == State.Delegating)
            {
                Credential = ReadCredential(request);
                _state = State.Complete;
                return new SecurityStep(default, true);
            }

            var (answer, next) = state == State.Proving
                ? (Prove(request), State.Delegating)
                : await AuthenticateAsync(request, cancellationToken).ConfigureAwait(false);
            var encoded = answer.Encode();
            _state = next;
            return new SecurityStep(encoded, false);
        }
        catch (SecurityContextException e)
        {
            Refusal = new TsRequest { ErrorCode = LogonStatuses.Of(e) }.Encode();
            throw;
        }
    }

    private async ValueTask<(TsRequest Answer, State Next)> AuthenticateAsync(
        TsRequest request, CancellationToken cancellationToken)
    {
        if (request.Token is not { } token)
        {
            throw SspiError.InvalidToken("a CredSSP message of the client has no token");
        }

        var step = await _binding.Security.StepAsync(token, cancellationToken).ConfigureAwait(false);
        if (step.IsComplete && request.PublicKeyProof is not null)
        {
            // The client is done as well, and does not wait for a token.
            return (Prove(request), State.Delegating);
        }

        if (step.Token.IsEmpty || request.PublicKeyProof is not null)
        {
            throw SspiError.InvalidToken(
                step.IsComplete
                    ? "the client did not prove that it knows the public key of the TLS session"
                    : "the client ended the authentication too early");
        }

        return (new TsRequest { Token = step.Token.ToArray() }, step.IsComplete ? State.Proving : State.Authenticating);
    }

    private TsRequest Prove(TsRequest request)
    {
        if (request.Nonce is not { Length: TsRequest.NonceLength } nonce)
        {
            throw SspiError.InvalidToken("a CredSSP message of the client has no nonce, or one of another length");
        }

        _binding.Check(isClient: true, nonce, request.PublicKeyProof);
        return new TsRequest { PublicKeyProof = _binding.Prove(isClient: false, nonce) };
    }

    private NetworkCredential? ReadCredential(TsRequest request)
    {
        if (request.AuthInfo is not { } encrypted)
        {
            throw SspiError.InvalidToken("a CredSSP message of the client has no credentials");
        }

        var credentials = _binding.Unwrap(encrypted);
        try
        {
            return TsCredentials.Decode(credentials);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(credentials);
        }
    }
}
