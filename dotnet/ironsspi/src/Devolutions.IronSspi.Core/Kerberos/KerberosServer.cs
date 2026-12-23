using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// The server side of Kerberos (RFC 4120 3.2, RFC 4121, MS-KILE). It needs no KDC: the client brings a ticket that the
/// KDC has encrypted with the key of the service, and an authenticator that only the client can have made.
/// </summary>
internal sealed class KerberosServer : KerberosMechanism
{
    private readonly ServiceKeys _keys;
    private readonly byte[]? _channelBinding;
    private readonly bool _requiresChannelBinding;
    private readonly bool _isDceStyle;

    private State _state;
    private KerberosKey? _sessionKey;
    private EncryptedData? _reply;
    private uint _sequenceNumber;
    private GssFlags? _flags;
    private bool _isBound;
    private string? _clientName;

    /// <exception cref="ArgumentException">The key of the service cannot be one.</exception>
    internal KerberosServer(ServerSecurityOptions options)
    {
        _keys = ServiceKeys.Of(options.KerberosKey!);
        _channelBinding = options.ChannelBinding is { } binding ? ChannelBindingHash.Compute(binding) : null;
        _requiresChannelBinding = options.RequireChannelBinding;
        _isDceStyle = options.DceStyle;
    }

    private enum State
    {
        Initial,

        /// <summary>In the DCE style, the client has yet to answer the server's AP-REP.</summary>
        ApplicationReply,

        Complete,
    }

    /// <summary>How far the clocks of the client and of the KDC may be off.</summary>
    internal TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    internal ReplayCache Replays { get; init; } = ReplayCache.Shared;

    internal override bool IsConfidential => IsEncryptionRequested == true;

    internal override string? ClientName => _clientName;

    internal override bool? IsChannelBound => !_isBound ? false : _channelBinding is null ? null : true;

    /// <summary>Null when the client did not say, as one that does not use GSS-API.</summary>
    internal override bool? IsSigningRequested => _flags?.HasFlag(GssFlags.Integrity);

    internal override bool? IsEncryptionRequested => _flags?.HasFlag(GssFlags.Confidentiality);

    internal override ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken) =>
        new(Step(token));

    public override void Dispose()
    {
        _sessionKey?.Dispose();
        base.Dispose();
    }

    private SecurityStep Step(ReadOnlyMemory<byte> token)
    {
        switch (_state)
        {
            case State.Initial:
                var answer = Accept(ApplicationRequest.Decode(Unframe(token)));
                _state = _isDceStyle && answer.Length != 0 ? State.ApplicationReply : State.Complete;
                return new SecurityStep(answer, _state == State.Complete);
            case State.ApplicationReply:
                AcceptReply(ApplicationReply.Decode(token));
                _state = State.Complete;
                return new SecurityStep(default, true);
            default:
                throw SspiError.InvalidToken("the client sent one more Kerberos token than expected");
        }
    }

    private ReadOnlyMemory<byte> Unframe(ReadOnlyMemory<byte> token)
    {
        if (_isDceStyle)
        {
            return token;
        }

        var (type, message) = KerberosFraming.Decode(token);
        return type == KerberosFraming.ApplicationRequest
            ? message
            : throw new WireFormatException("the client's Kerberos token is not a request");
    }

    /// <summary>Authenticates the client, and returns the proof of the server, if the client asks for it.</summary>
    private byte[] Accept(ApplicationRequest request)
    {
        using var ticket = OpenTicket(request.Ticket);
        CheckTimes(ticket);
        using var authenticator = OpenAuthenticator(request.Authenticator, ticket.SessionKey);
        if (!ticket.ClientRealm.Equals(authenticator.ClientRealm, StringComparison.Ordinal)
            || !ticket.Client.Components.SequenceEqual(authenticator.Client.Components, StringComparer.Ordinal))
        {
            throw SspiError.InvalidToken("the ticket is not that of the client");
        }

        CheckChecksum(authenticator);
        Replays.Add(request.Authenticator.Cipher, authenticator.Time, MaxClockSkew, Clock);
        _clientName = Format(ticket);

        var number = authenticator.SequenceNumber ?? 0;
        if ((request.Options & ApplicationRequest.MutualRequired) == 0)
        {
            // The client expects the server to count from the same number, as nothing tells it another one.
            Protection = new KerberosProtection(
                ChooseClientKey(authenticator, ticket.SessionKey), false, false, number, number, _isDceStyle);
            return [];
        }

        _sequenceNumber = CreateSequenceNumber();
        _sessionKey = Copy(ticket.SessionKey);
        var subkey = KerberosKey.Generate(_sessionKey.Type);
        Protection = new KerberosProtection(subkey, false, true, _sequenceNumber, number, _isDceStyle);
        var proof = new ApplicationReplyPart(
            authenticator.Time, authenticator.Time.GetMicroseconds(), subkey, _sequenceNumber);
        _reply = EncryptedData.Encrypt(_sessionKey, KeyUsage.ApplicationReply, proof.Encode());
        var message = ApplicationReply.Encode(_reply);
        return _isDceStyle ? message : KerberosFraming.Encode(KerberosFraming.ApplicationReply, message);
    }

    /// <summary>The third leg, with which the client tells that it has the server's number (MS-KILE 3.4.5.1).</summary>
    private void AcceptReply(EncryptedData reply)
    {
        // It is made as the server's own is, which therefore must not pass for it.
        if (reply.Cipher.AsSpan().SequenceEqual(_reply!.Cipher))
        {
            throw SspiError.InvalidToken("the client sent the server's own token back");
        }

        var part = Open(reply, _sessionKey!);
        part.Subkey?.Dispose();
        if (part.SequenceNumber != _sequenceNumber)
        {
            throw SspiError.InvalidToken("the client answered another Kerberos token");
        }
    }

    private TicketPart OpenTicket(Ticket ticket)
    {
        // The name is not protected: it only tells which key to use.
        if (!ticket.Service.Names(_keys.Name))
        {
            throw SspiError.InvalidToken("the client has a ticket for another service");
        }

        var type = EncryptionType.Find(ticket.Part.EncryptionType)
            ?? throw SspiError.NoCommonEncryption(
                $"the ticket is encrypted with the type {ticket.Part.EncryptionType}: the account of the service needs AES keys");
        using var key = _keys.CreateKey(type);
        byte[] clear;
        try
        {
            clear = ticket.Part.Decrypt(key, KeyUsage.Ticket);
        }
        catch (SecurityContextException e) when (e.Error == SecurityError.MessageAltered)
        {
            throw SspiError.WrongServiceKey();
        }

        try
        {
            return TicketPart.Decode(clear);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }

    private void CheckTimes(TicketPart ticket)
    {
        // Compared as differences, because a time may be close to the last one that there is.
        var now = Clock.GetUtcNow();
        if ((ticket.Flags & TicketPart.Invalid) != 0
            || (ticket.StartTime ?? ticket.AuthenticationTime) - now > MaxClockSkew)
        {
            throw SspiError.InvalidToken("the client's ticket is not valid yet");
        }

        if (now - ticket.EndTime > MaxClockSkew)
        {
            throw SspiError.InvalidToken("the client's ticket has expired");
        }
    }

    private static Authenticator OpenAuthenticator(EncryptedData data, KerberosKey sessionKey)
    {
        var clear = data.Decrypt(sessionKey, KeyUsage.Authenticator);
        try
        {
            return Authenticator.Decode(clear);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }

    /// <summary>Reads what the client asks for, and checks the channel that it is bound to.</summary>
    private void CheckChecksum(Authenticator authenticator)
    {
        ReadOnlySpan<byte> binding = default;
        if (authenticator.Checksum is { Type: GssChecksumType, Value: var value })
        {
            if (value.Length < GssChecksumLength
                || BinaryPrimitives.ReadInt32LittleEndian(value) != ChannelBindingHash.Length)
            {
                throw new WireFormatException("the checksum of a client of GSS-API is malformed");
            }

            binding = value.AsSpan(sizeof(int), ChannelBindingHash.Length);
            _flags = (GssFlags)BinaryPrimitives.ReadInt32LittleEndian(value.AsSpan(sizeof(int) + ChannelBindingHash.Length));
        }

        // Zeros mean that there is none.
        _isBound = binding.ContainsAnyExcept((byte)0);
        if (_channelBinding is null)
        {
            return;
        }

        if (_isBound ? !CryptographicOperations.FixedTimeEquals(binding, _channelBinding) : authenticator.IsChannelBound)
        {
            throw SspiError.BadBindings("the client is bound to another channel");
        }

        if (!_isBound && _requiresChannelBinding)
        {
            throw SspiError.BadBindings("the client did not bind its authentication to the channel");
        }
    }

    /// <summary>The key of the messages when the server makes none (RFC 4121 2).</summary>
    private static KerberosKey ChooseClientKey(Authenticator authenticator, KerberosKey sessionKey) =>
        authenticator.UnsupportedSubkeyType is { } type
            ? throw SspiError.NoCommonEncryption($"the client's key has the encryption type {type}, which is not supported")
            : Copy(authenticator.Subkey ?? sessionKey);

    private static KerberosKey Copy(KerberosKey key) => new(key.Type, key.Value.ToArray());

    /// <summary>
    /// The name of the client as RFC 1964 2.1.1 writes it: a backslash comes before what separates its parts.
    /// </summary>
    private static string Format(TicketPart ticket)
    {
        var text = new StringBuilder();
        foreach (var component in ticket.Client.Components)
        {
            _ = Append(text.Length == 0 ? text : text.Append('/'), component);
        }

        return Append(text.Append('@'), ticket.ClientRealm).ToString();

        static StringBuilder Append(StringBuilder text, string value)
        {
            foreach (var character in value)
            {
                _ = (character is '/' or '@' or '\\' ? text.Append('\\') : text).Append(character);
            }

            return text;
        }
    }
}
