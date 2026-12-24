using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The client side as the current user of Linux and macOS, through the system's GSSAPI, with the Kerberos ticket that
/// <c>kinit</c> or the login to the machine got.
/// </summary>
/// <remarks>
/// Not through <see cref="System.Net.Security.NegotiateAuthentication"/>: it does not ask for the detection of replayed and lost
/// messages, always asks for signing, which Windows refuses inside of TLS, and gives no session key.
/// </remarks>
internal sealed class GssapiClientContext : SecurityExchange
{
    /// <summary>The errors of Kerberos (krb5.h) that say what to do.</summary>
    private const uint ClockSkew = unchecked((uint)-1765328347);
    private const uint NoKdc = unchecked((uint)-1765328228);
    private const uint UnknownRealm = unchecked((uint)-1765328230);
    private const uint TicketExpired = unchecked((uint)-1765328352);
    private const uint UnknownService = unchecked((uint)-1765328377);
    private const uint NoCache = unchecked((uint)-1765328189);
    private const uint NoTicket = unchecked((uint)-1765328243);

    private readonly GssapiHandle _handle = new();
    private readonly object _messages = new();
    private readonly bool _negotiate;
    private readonly uint _flags;
    private readonly byte[] _channelBinding;
    private readonly string _targetName;
    private bool _started;
    private bool _isDelegated;

    internal GssapiClientContext(ClientSecurityOptions options)
    {
        _negotiate = options.Package switch
        {
            SecurityPackage.Kerberos => false,
            SecurityPackage.Negotiate => true,
            _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
        };
        if (options.ChannelBinding is { Length: 0 })
        {
            throw new ArgumentException("the channel binding is empty", nameof(options));
        }

        _targetName = options.TargetName;
        _channelBinding = options.ChannelBinding?.ToArray() ?? [];
        IsConfidential = options.Encrypt;
        _flags = Gssapi.Mutual
            | (options.Encrypt ? Gssapi.Confidentiality : 0)
            | (options.Encrypt || options.Sign ? Gssapi.Integrity | Gssapi.Replay | Gssapi.Sequence : 0)
            | (options.DceStyle ? Gssapi.DceStyle : 0)
            | (options.Delegate ? Gssapi.Delegate : 0);
    }

    protected override bool IsConfidential { get; }

    protected override bool MayBlock => true;

    /// <summary>There is nobody else to run as here.</summary>
    protected override bool RunsAsProcess => false;

    protected override bool HasDelegated => _isDelegated;

    protected override SecurityStep Step(ReadOnlyMemory<byte> token)
    {
        if (_started == token.IsEmpty)
        {
            throw _started
                ? new SecurityContextException(SecurityError.InvalidToken, "the server sent no token")
                : new ArgumentException("the client goes first: its first step takes an empty token", nameof(token));
        }

        uint minor;
        if (!_started)
        {
            _started = true;
            var prepared = Gssapi.Prepare(
                _handle, _negotiate, isProtected: (_flags & Gssapi.Integrity) != 0, _targetName, out minor);
            if (Gssapi.IsError(prepared))
            {
                throw LoginFailed(prepared, minor);
            }
        }

        var major = Gssapi.Step(
            _handle, _negotiate, _flags, _channelBinding, token.Span, out var output, out var granted, out minor);
        if (Gssapi.IsError(major))
        {
            throw LoginFailed(major, minor);
        }

        if ((major & Gssapi.ContinueNeeded) != 0)
        {
            return new SecurityStep(output, false);
        }

        // A context without what was asked for is never used. Delegation is the KDC's choice.
        var missing = _flags & ~granted & ~Gssapi.Delegate;
        if (missing != 0)
        {
            throw new SecurityContextException(
                SecurityError.Other,
                "the authentication did not give what was asked for: "
                + ((missing & Gssapi.Mutual) != 0 ? "the server's proof of its identity"
                    : (missing & Gssapi.Confidentiality) != 0 ? "encryption"
                    : (missing & Gssapi.Integrity) != 0 ? "signing"
                    : (missing & Gssapi.DceStyle) != 0 ? "the style of DCE"
                    : "the detection of replayed messages"));
        }

        _isDelegated = (granted & Gssapi.Delegate) != 0;
        return new SecurityStep(output, true);
    }

    private SecurityContextException LoginFailed(uint major, uint minor)
    {
        const string getOne = "the current user has no valid Kerberos ticket: get one with kinit";
        var (error, reason) = (minor, major & 0xFFFF0000) switch
        {
            (ClockSkew, _) => (SecurityError.TimeSkew, "the clocks are too far apart"),
            (UnknownService, _) => (SecurityError.UnknownTarget, $"the KDC does not know {_targetName}"),
            (NoKdc or UnknownRealm, _) => (SecurityError.NoAuthority, "the KDC cannot be reached"),
            (NoCache or NoTicket or TicketExpired, _) => (SecurityError.LogonDenied, getOne),
            (_, Gssapi.NoCredentials or Gssapi.CredentialsExpired or Gssapi.DefectiveCredentials) =>
                (SecurityError.LogonDenied, getOne),
            (_, Gssapi.BadBindings) => (SecurityError.BadChannelBinding, "the server is bound to another channel"),
            (_, Gssapi.DefectiveToken or Gssapi.BadSignature) =>
                (SecurityError.InvalidToken, "the server's token is not valid"),
            _ => (SecurityError.Other, "the authentication failed"),
        };
        return new SecurityContextException(error, $"{reason} (GSSAPI: {Gssapi.Describe(major, minor)})");
    }

    /// <summary>What Negotiate chose too: the ticket is only for Kerberos, and nothing else was offered.</summary>
    protected override string GetMechanism() => KerberosPackage;

    protected override SecuritySizes QuerySizes()
    {
        if ((_flags & Gssapi.Integrity) == 0)
        {
            return default;
        }

        // Those of the usual ciphers of Active Directory, which are the longest: 16 bytes of header, and the checksum.
        const int signature = 28;
        if (!IsConfidential || !Gssapi.CanSeal)
        {
            return new SecuritySizes(signature, 0, 1);
        }

        var major = Gssapi.GetSealLength(_handle, out var length, out var minor);
        return Gssapi.IsError(major)
            ? throw new SecurityContextException(
                SecurityError.Other, $"the sizes of the messages are not known (GSSAPI: {Gssapi.Describe(major, minor)})")
            : new SecuritySizes(signature, length, 1);
    }

    public override byte[] GetSessionKey()
    {
        ThrowIfUnusable();
        var major = Gssapi.GetSessionKey(_handle, out var key, out var minor);
        return !Gssapi.IsError(major) && key.Length > 0
            ? key
            : throw new SecurityContextException(
                SecurityError.Other, $"there is no session key (GSSAPI: {Gssapi.Describe(major, minor)})");
    }

    public override byte[] Wrap(ReadOnlySpan<byte> data)
    {
        ThrowIfNotConfidential();
        lock (_messages)
        {
            var major = Gssapi.Wrap(_handle, data, out var token, out var encrypted, out var minor);
            return major == Gssapi.Complete && encrypted ? token : throw NotProtected(major, minor);
        }
    }

    public override byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
    {
        ThrowIfUnusable();

        // The library may move the bytes of its input.
        var storage = token.ToArray();
        lock (_messages)
        {
            var major = Gssapi.Unwrap(_handle, storage, out var data, out encrypted, out var minor);
            if (major == Gssapi.Complete)
            {
                return data;
            }

            CryptographicOperations.ZeroMemory(data);
            throw Refuse(major, minor);
        }
    }

    public override byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix)
    {
        ThrowIfNotConfidential();
        ThrowIfNoParts();
        var token = new byte[Sizes.SecurityTrailer];
        lock (_messages)
        {
            var major = Gssapi.Seal(_handle, signedPrefix, data, signedSuffix, token, out var encrypted, out var minor);
            return major == Gssapi.Complete && encrypted ? token : throw NotProtected(major, minor);
        }
    }

    public override void Unseal(
        ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token)
    {
        ThrowIfNotConfidential();
        ThrowIfNoParts();

        // The library writes to it.
        var storage = token.ToArray();
        lock (_messages)
        {
            var major = Gssapi.Unseal(_handle, signedPrefix, data, signedSuffix, storage, out var encrypted, out var minor);
            if (major == Gssapi.Complete && encrypted)
            {
                return;
            }

            data.Clear();
            Fail();
            throw major == Gssapi.Complete ? Altered("the message is not encrypted") : Refuse(major, minor);
        }
    }

    public override byte[] Sign(ReadOnlySpan<byte> data)
    {
        ThrowIfUnusable();
        lock (_messages)
        {
            var major = Gssapi.Sign(_handle, data, out var token, out var minor);
            return major == Gssapi.Complete ? token : throw NotProtected(major, minor);
        }
    }

    public override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        ThrowIfUnusable();
        lock (_messages)
        {
            var major = Gssapi.Verify(_handle, data, token, out var minor);
            if (major != Gssapi.Complete)
            {
                throw Refuse(major, minor);
            }
        }
    }

    protected override void DisposeLibrary() => _handle.Dispose();

    private SecurityContextException NotProtected(uint major, uint minor)
    {
        Fail();
        return new SecurityContextException(
            SecurityError.Other, $"the message could not be protected (GSSAPI: {Gssapi.Describe(major, minor)})");
    }

    /// <summary>Also a message that is authentic, but was replayed or comes after one that is missing.</summary>
    private SecurityContextException Refuse(uint major, uint minor)
    {
        Fail();
        return Altered(
            Gssapi.IsError(major)
                ? $"the peer's message was altered (GSSAPI: {Gssapi.Describe(major, minor)})"
                : "the peer's message is out of order");
    }

    private static void ThrowIfNoParts()
    {
        if (!Gssapi.CanSeal)
        {
            throw new NotSupportedException("the system's GSSAPI cannot encrypt a message in place, as RPC needs");
        }
    }
}
