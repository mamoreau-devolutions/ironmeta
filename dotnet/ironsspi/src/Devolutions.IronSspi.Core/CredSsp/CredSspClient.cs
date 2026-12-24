using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.CredSsp;

/// <summary>
/// The client side of CredSSP (MS-CSSP), without I/O: it authenticates inside a TLS session, makes sure that the server
/// that it authenticated to is the one at the other end of that session, and then gives it the password of the user.
/// </summary>
/// <remarks>
/// <para>
/// With Kerberos, the exchange takes the place of the check of the server's certificate, which is often a self-signed
/// one: it proves that the server is the one of the target name. With NTLM, it only proves that the server knows the
/// user's password, or can ask a domain controller, as every computer of the domain can. Negotiate ends with NTLM when
/// it finds no KDC, or when anyone on the way says so.
/// </para>
/// <para>
/// So the server gets no credentials after NTLM: the exchange fails when the authentication ends, unless
/// <see cref="AllowsNtlm"/> is set.
/// </para>
/// <para>Not thread-safe. Once a step has failed, this is of no more use: close the connection.</para>
/// </remarks>
public sealed class CredSspClient
{
    private readonly TlsBinding _binding;
    private readonly NetworkCredential? _delegated;
    private readonly SmartCardCredential? _card;
    private State _state;

    /// <param name="security">
    /// The client side of the authentication, not started, with encryption. The caller disposes it after the exchange.
    /// </param>
    /// <param name="publicKey">
    /// That of the server's certificate in the TLS session, as <c>X509Certificate.GetPublicKey</c> has it.
    /// </param>
    /// <param name="delegated">
    /// The account that the server gets, which is that of the authentication as a rule. Null to give it none, as in the
    /// Restricted Admin mode of Remote Desktop, which the client and the server must have agreed on.
    /// </param>
    /// <exception cref="ArgumentException">
    /// The authentication has started, there is no key, or the password is an NT hash.
    /// </exception>
    public CredSspClient(ISecurityContext security, ReadOnlySpan<byte> publicKey, NetworkCredential? delegated)
    {
        _binding = Bind(security, publicKey);
        if (delegated is not null && NtlmComputations.IsHash(delegated.Password))
        {
            throw new ArgumentException("the server needs the password, not its NT hash", nameof(delegated));
        }

        _delegated = delegated;
    }

    private CredSspClient(TlsBinding binding, SmartCardCredential card) => (_binding, _card) = (binding, card);

    private enum State
    {
        Initial,
        Authenticating,

        /// <summary>The server is to prove that it is the one of the TLS session.</summary>
        Proving,

        Complete,

        /// <summary>A step has failed, or is running.</summary>
        Unusable,
    }

    /// <summary>Whether the server has proved who it is, and the last message was made.</summary>
    public bool IsComplete => _state == State.Complete;

    /// <summary>
    /// Gives the server the account also when only NTLM authenticated it. For a caller that knows the server in another
    /// way, such as by its certificate, which the TLS handshake has checked for the name of the server.
    /// </summary>
    public bool AllowsNtlm { get; init; }

    /// <summary>A random number, which only a test chooses.</summary>
    internal byte[] Nonce { get; init; } = RandomNumberGenerator.GetBytes(TsRequest.NonceLength);

    /// <summary>
    /// Creates one that gives the server a smart card and its PIN, instead of an account with its password. It has them
    /// only after Kerberos, which a certificate takes in any case.
    /// </summary>
    /// <param name="security">
    /// As for an account. Its options have the certificate of the card
    /// (<see cref="KerberosClientOptions.Certificate"/>).
    /// </param>
    /// <param name="publicKey">As for an account.</param>
    /// <param name="card">Where the server finds the key of the user, on a card that it can reach.</param>
    /// <exception cref="ArgumentException">The authentication has started, or there is no key.</exception>
    public static CredSspClient ForSmartCard(
        ISecurityContext security, ReadOnlySpan<byte> publicKey, SmartCardCredential card)
    {
        ArgumentNullException.ThrowIfNull(card);
        return new CredSspClient(Bind(security, publicKey), card);
    }

    /// <summary>
    /// Processes the message of the server, which is empty in the first step, and returns the next one to send. The
    /// last one has the password.
    /// </summary>
    /// <exception cref="SecurityContextException">
    /// The authentication failed, the server refused it, or it is not the server of the TLS session.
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
        if (state == State.Proving)
        {
            _binding.Check(isClient: false, Nonce, Read(message).PublicKeyProof);
            var last = Delegate();
            _state = State.Complete;
            return new SecurityStep(last, true);
        }

        ReadOnlyMemory<byte> token = default;
        if (state == State.Authenticating)
        {
            token = Read(message).Token ?? throw SspiError.InvalidToken("a CredSSP message of the server has no token");
        }

        var security = _binding.Security;
        var step = await security.StepAsync(token, cancellationToken).ConfigureAwait(false);
        var request = new TsRequest { Token = step.Token.IsEmpty ? null : step.Token.ToArray() };
        if (step.IsComplete)
        {
            ThrowIfUnproven();
            request = request with { PublicKeyProof = _binding.Prove(isClient: true, Nonce), Nonce = Nonce };
        }

        var encoded = request.Encode();
        _state = step.IsComplete ? State.Proving : State.Authenticating;
        return new SecurityStep(encoded, false);
    }

    /// <summary>
    /// Checks a message that came after the last one: a server that does not want the account that it got may say so.
    /// </summary>
    /// <exception cref="SecurityContextException">It is a refusal, or malformed.</exception>
    public void ThrowIfRefused(ReadOnlyMemory<byte> message) => _ = Read(message);

    internal static TlsBinding Bind(ISecurityContext security, ReadOnlySpan<byte> publicKey)
    {
        ArgumentNullException.ThrowIfNull(security);
        if (security.IsComplete)
        {
            throw new ArgumentException("the authentication is already complete", nameof(security));
        }

        return publicKey.IsEmpty
            ? throw new ArgumentException("there is no public key", nameof(publicKey))
            : new TlsBinding(security, publicKey.ToArray());
    }

    /// <summary>Whatever is not Kerberos counts as NTLM.</summary>
    private void ThrowIfUnproven()
    {
        if (!AllowsNtlm && (_delegated is not null || _card is not null)
            && !_binding.Security.PackageName.Equals("Kerberos", StringComparison.OrdinalIgnoreCase))
        {
            throw SspiError.NoDelegationOverNtlm();
        }
    }

    private TsRequest Read(ReadOnlyMemory<byte> message)
    {
        var request = TsRequest.Decode(message);
        if (request.ErrorCode is { } code and not 0)
        {
            throw LogonStatuses.ToException(code);
        }

        _binding.CheckVersion(request.Version);
        return request;
    }

    private byte[] Delegate()
    {
        var credentials = _card is null ? TsCredentials.Encode(_delegated) : TsCredentials.EncodeSmartCard(_card);
        try
        {
            return new TsRequest { AuthInfo = _binding.Security.Wrap(credentials) }.Encode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(credentials);
        }
    }
}
