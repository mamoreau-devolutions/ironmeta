using System.Formats.Asn1;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>What a client asks a KDC for (<c>KDC-REQ-BODY</c>, RFC 4120 5.4.1).</summary>
internal sealed record KdcRequestBody
{
    internal const uint Forwardable = 0x40000000;
    internal const uint Renewable = 0x00800000;

    /// <summary>The KDC may answer with other names, or with a referral to another realm (RFC 6806).</summary>
    internal const uint Canonicalize = 0x00010000;

    internal const uint RenewableOk = 0x00000010;

    /// <summary>
    /// The ticket is for a user who has no key at hand but that of a ticket, which comes with the request (RFC 4120
    /// 2.9.2).
    /// </summary>
    internal const uint EncryptInSessionKey = 0x00000008;

    private const int NetBiosAddress = 20;

    internal required uint Options { get; init; }

    /// <summary>Only for the authentication service: later, a ticket names the client.</summary>
    internal PrincipalName? Client { get; init; }

    internal required string Realm { get; init; }

    internal required PrincipalName Service { get; init; }

    internal required DateTimeOffset Till { get; init; }

    internal required uint Nonce { get; init; }

    /// <summary>The name of this computer; null to leave it out.</summary>
    internal string? Workstation { get; init; }

    /// <summary>The ticket that goes with <see cref="EncryptInSessionKey"/>; null to leave it out.</summary>
    internal Ticket? AdditionalTicket { get; init; }

    internal byte[] Encode() => KerberosAsn.Write(writer =>
    {
        writer.WriteFlags(0, Options);
        Client?.Write(writer, 1);
        writer.WriteText(2, Realm);
        Service.Write(writer, 3);
        writer.WriteTime(5, Till);
        writer.WriteTime(6, Till);
        writer.WriteInteger(7, Nonce);
        writer.WriteField(8, () =>
        {
            using (writer.PushSequence())
            {
                foreach (var type in EncryptionType.All)
                {
                    writer.WriteInteger(type.Id);
                }
            }
        });
        if (Workstation is not null)
        {
            writer.WriteField(9, () =>
            {
                using (writer.PushSequence())
                using (writer.PushSequence())
                {
                    writer.WriteInteger(0, NetBiosAddress);
                    writer.WriteOctets(1, System.Text.Encoding.UTF8.GetBytes(Workstation));
                }
            });
        }

        if (AdditionalTicket is not null)
        {
            writer.WriteField(11, () =>
            {
                using (writer.PushSequence())
                {
                    writer.WriteEncodedValue(AdditionalTicket.Encoded.Span);
                }
            });
        }
    });
}

/// <summary>An AS-REQ or a TGS-REQ.</summary>
internal static class KdcRequest
{
    internal const int Authentication = 10;
    internal const int TicketGranting = 12;

    internal static byte[] Encode(int type, IReadOnlyList<PreAuthenticationData> data, byte[] body) =>
        KerberosAsn.Write(type, writer =>
        {
            writer.WriteInteger(1, KerberosAsn.Version);
            writer.WriteInteger(2, type);
            PreAuthenticationData.Write(writer, 3, data);
            writer.WriteField(4, () => writer.WriteEncodedValue(body));
        });

    /// <summary>Asks for the client's groups in its tickets (MS-KILE 2.2.3).</summary>
    internal static PreAuthenticationData PacRequest { get; } = new(
        PreAuthenticationData.PacRequest,
        KerberosAsn.Write(static writer => writer.WriteField(0, () => writer.WriteBoolean(true))));

    /// <summary>
    /// The branch-aware option of MS-KILE 2.2.10, which gives a referral for a name of another branch office.
    /// </summary>
    internal static PreAuthenticationData PacOptions { get; } = new(
        PreAuthenticationData.PacOptions, KerberosAsn.Write(static writer => writer.WriteFlags(0, 0x40000000)));

    /// <summary>Asks for a <see cref="PreAuthenticationData.Freshness"/>.</summary>
    internal static PreAuthenticationData FreshnessRequest { get; } = new(PreAuthenticationData.Freshness, []);

    /// <summary>Asks for a <see cref="PreAuthenticationData.RequestChecksum"/>.</summary>
    internal static PreAuthenticationData ChecksumRequest { get; } = new(PreAuthenticationData.RequestChecksum, []);

    /// <summary>The time, encrypted with the key of the password (RFC 4120 5.2.7.2).</summary>
    internal static PreAuthenticationData EncryptTimestamp(KerberosKey key, DateTimeOffset now)
    {
        var timestamp = KerberosAsn.Write(writer =>
        {
            writer.WriteTime(0, now);
            writer.WriteInteger(1, now.GetMicroseconds());
        });
        var value = new AsnWriter(AsnEncodingRules.DER);
        EncryptedData.Encrypt(key, KeyUsage.Timestamp, timestamp).Write(value);
        return new PreAuthenticationData(PreAuthenticationData.EncryptedTimestamp, value.Encode());
    }

    internal static int GetMicroseconds(this DateTimeOffset time) =>
        (int)(time.Ticks % TimeSpan.TicksPerSecond / TimeSpan.TicksPerMicrosecond);
}

/// <summary>
/// What a key encrypts or signs, so that nothing passes for something else (RFC 4120 7.5.1, RFC 4121 2).
/// </summary>
internal static class KeyUsage
{
    internal const int Timestamp = 1;
    internal const int Ticket = 2;
    internal const int AuthenticationReply = 3;
    internal const int TicketGrantingRequestChecksum = 6;
    internal const int TicketGrantingRequestAuthenticator = 7;
    internal const int TicketGrantingReply = 8;
    internal const int TicketGrantingReplyWithSubkey = 9;
    internal const int Authenticator = 11;
    internal const int ApplicationReply = 12;
    internal const int AcceptorSeal = 22;
    internal const int AcceptorSign = 23;
    internal const int InitiatorSeal = 24;
    internal const int InitiatorSign = 25;
    internal const int AuthenticationRequest = 56;
}

/// <summary>An AS-REP or a TGS-REP (RFC 4120 5.4.2).</summary>
internal sealed record KdcReply(
    List<PreAuthenticationData> Data, string ClientRealm, PrincipalName Client, Ticket Ticket, EncryptedData Part)
{
    internal const int Authentication = 11;
    internal const int TicketGranting = 13;

    internal byte[] Encode(int type) => KerberosAsn.Write(type, writer =>
    {
        writer.WriteInteger(0, KerberosAsn.Version);
        writer.WriteInteger(1, type);
        if (Data.Count != 0)
        {
            PreAuthenticationData.Write(writer, 2, Data);
        }

        writer.WriteText(3, ClientRealm);
        Client.Write(writer, 4);
        writer.WriteField(5, () => writer.WriteEncodedValue(Ticket.Encoded.Span));
        writer.WriteField(6, () => Part.Write(writer));
    });

    internal static KdcReply Decode(ReadOnlyMemory<byte> message, int type)
    {
        var fields = KerberosAsn.ReadMessage(message, type);
        fields.ReadExpected(0, KerberosAsn.Version);
        fields.ReadExpected(1, type);
        var data = fields.Enter(2) is { } field ? PreAuthenticationData.Read(KerberosAsn.ReadOnly(field)) : [];
        var reply = new KdcReply(
            data, fields.ReadText(3), PrincipalName.Read(fields, 4), Ticket.Read(fields, 5), EncryptedData.Read(fields, 6));
        fields.ThrowIfNotEmpty();
        return reply;
    }
}

/// <summary>The part of a <see cref="KdcReply"/> that only the client can read (<c>EncKDCRepPart</c>).</summary>
/// <param name="Data">What the KDC adds, still encoded (<c>encrypted-pa-data</c>, RFC 6806 11); null for nothing.</param>
internal sealed record KdcReplyPart(
    KerberosKey SessionKey, uint Nonce, string Realm, PrincipalName Service, byte[]? Data)
{
    /// <summary>KDCs use either type for both replies (RFC 4120 5.4.2).</summary>
    private const int Authentication = 25;
    private const int TicketGranting = 26;

    /// <param name="type">That of the <see cref="KdcReply"/>.</param>
    /// <param name="ticket">What is in the ticket, most of which the client is told.</param>
    /// <param name="nonce">The number of the request, encoded as it was there.</param>
    /// <param name="realm">That of the service.</param>
    /// <param name="service">The name in the ticket.</param>
    /// <param name="addresses">Those of the request, encoded; null when it had none.</param>
    internal static byte[] Encode(
        int type,
        TicketPart ticket,
        ReadOnlyMemory<byte> nonce,
        string realm,
        PrincipalName service,
        ReadOnlyMemory<byte>? addresses) => KerberosAsn.Write(
        type == KdcReply.Authentication ? Authentication : TicketGranting,
        writer =>
        {
            SessionKeys.Write(writer, 0, ticket.SessionKey);
            writer.WriteField(1, () =>
            {
                using (writer.PushSequence())
                using (writer.PushSequence())
                {
                    // Nothing keeps when the client was here last.
                    writer.WriteInteger(0, 0);
                    writer.WriteTime(1, ticket.AuthenticationTime);
                }
            });
            writer.WriteField(2, () => writer.WriteEncodedValue(nonce.Span));
            writer.WriteFlags(4, ticket.Flags);
            writer.WriteTime(5, ticket.AuthenticationTime);
            if (ticket.StartTime is { } start)
            {
                writer.WriteTime(6, start);
            }

            writer.WriteTime(7, ticket.EndTime);
            writer.WriteText(9, realm);
            service.Write(writer, 10);
            if (addresses is { } value)
            {
                writer.WriteField(11, () => writer.WriteEncodedValue(value.Span));
            }
        });

    internal static KdcReplyPart Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, Authentication, TicketGranting);
        var key = SessionKeys.Read(fields, 0);
        try
        {
            // The last times that the client asked.
            _ = fields.EnterRequired(1);
            var nonce = fields.ReadUInt32(2);

            // When the key expires, the flags, and the times of the ticket.
            for (var tag = 3; tag <= 8; tag++)
            {
                fields.Skip(tag);
            }

            var realm = fields.ReadText(9);
            var service = PrincipalName.Read(fields, 10);

            // The addresses that the client may have.
            fields.Skip(11);
            return new KdcReplyPart(key, nonce, realm, service, fields.Enter(12)?.ReadEncodedValue().ToArray());
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }
}

/// <summary>The keys that messages have (<c>EncryptionKey</c>, RFC 4120 5.2.9).</summary>
internal static class SessionKeys
{
    internal static KerberosKey Read(AsnReader fields, int tag) => ReadOptional(fields, tag)
        ?? throw new WireFormatException($"field {tag} of a Kerberos message is missing");

    internal static KerberosKey? ReadOptional(AsnReader fields, int tag)
    {
        if (fields.Enter(tag) is not { } field)
        {
            return null;
        }

        var key = KerberosAsn.ReadOnly(field);
        var id = key.ReadInt32(0);
        var value = key.ReadOctets(1);
        key.ThrowIfNotEmpty();
        var type = EncryptionType.Find(id)
            ?? throw SspiError.InvalidToken($"a session key has the encryption type {id}, which is not supported");
        return new KerberosKey(type, value);
    }

    /// <summary>The encryption type of the key that comes next, if any. It is left there to be read.</summary>
    internal static int? PeekType(AsnReader fields, int tag) => fields.Clone().Enter(tag) is { } field
        ? KerberosAsn.ReadOnly(field).ReadInt32(0)
        : null;

    internal static void Write(AsnWriter writer, int tag, KerberosKey key) => writer.WriteField(tag, () =>
    {
        using (writer.PushSequence())
        {
            writer.WriteInteger(0, key.Type.Id);
            writer.WriteField(1, () => writer.WriteOctetString(key.Value));
        }
    });
}

/// <summary>
/// A refusal of a KDC or of a server (<c>KRB-ERROR</c>, RFC 4120 5.9.1). Nothing protects it on the way.
/// </summary>
internal sealed record KerberosError(int Code, DateTimeOffset ServerTime, byte[]? Data)
{
    internal const int MessageType = 30;

    private const int MaxMicroseconds = 999_999;

    /// <param name="realm">That of the service.</param>
    /// <param name="service">Whom the client asked.</param>
    /// <param name="text">For who looks at the message: nothing here reads it.</param>
    internal byte[] Encode(string realm, PrincipalName service, string text) => KerberosAsn.Write(MessageType, writer =>
    {
        writer.WriteInteger(0, KerberosAsn.Version);
        writer.WriteInteger(1, MessageType);
        writer.WriteTime(4, ServerTime);
        writer.WriteInteger(5, ServerTime.GetMicroseconds());
        writer.WriteInteger(6, Code);
        writer.WriteText(9, realm);
        service.Write(writer, 10);
        writer.WriteText(11, text);
        if (Data is not null)
        {
            writer.WriteOctets(12, Data);
        }
    });

    internal static KerberosError Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, MessageType);
        fields.ReadExpected(0, KerberosAsn.Version);
        fields.ReadExpected(1, MessageType);

        // The time of the client.
        fields.Skip(2);
        fields.Skip(3);
        var time = fields.ReadTime(4);
        var microseconds = Math.Min(fields.ReadUInt32(5), MaxMicroseconds);
        var code = fields.ReadInt32(6);

        // Both names, then a text of the peer's, which no message of ours repeats.
        for (var tag = 7; tag <= 11; tag++)
        {
            fields.Skip(tag);
        }

        var data = fields.ReadOptionalOctets(12);
        return new KerberosError(code, time.AddTicks(microseconds * TimeSpan.TicksPerMicrosecond), data);
    }
}

/// <summary>The codes of a <see cref="KerberosError"/> (RFC 4120 7.5.9).</summary>
internal static class KerberosErrorCode
{
    internal const int ClientExpired = 1;
    internal const int BadProtocolVersion = 3;
    internal const int ClientUnknown = 6;
    internal const int ServiceUnknown = 7;
    internal const int CannotPostdate = 10;
    internal const int NeverValid = 11;
    internal const int Policy = 12;
    internal const int BadOption = 13;
    internal const int EncryptionTypeUnsupported = 14;
    internal const int PreAuthenticationTypeUnsupported = 16;
    internal const int ClientRevoked = 18;
    internal const int ServiceRevoked = 19;
    internal const int KeyExpired = 23;
    internal const int PreAuthenticationFailed = 24;
    internal const int PreAuthenticationRequired = 25;
    internal const int ServerNoMatch = 26;
    internal const int BadIntegrity = 31;
    internal const int TicketExpired = 32;
    internal const int TicketNotYetValid = 33;
    internal const int NotForServer = 35;
    internal const int BadMatch = 36;
    internal const int TimeSkew = 37;
    internal const int BadVersion = 39;
    internal const int BadMessageType = 40;
    internal const int Modified = 41;
    internal const int NoKey = 45;
    internal const int InappropriateChecksum = 50;

    /// <summary>The reply does not fit in a datagram: the client is to ask again over TCP.</summary>
    internal const int ResponseTooBig = 52;

    internal const int Generic = 60;

    // Those of PKINIT (RFC 4556 3.2.2), on the certificate of the client.
    internal const int ClientNotTrusted = 62;
    internal const int InvalidSignature = 64;

    /// <summary>The KDC wants another curve, or a prime field, for the key agreement.</summary>
    internal const int KeyParametersNotAccepted = 65;

    internal const int WrongRealm = 68;
    internal const int CertificateNotVerified = 70;
    internal const int CertificateInvalid = 71;
    internal const int CertificateRevoked = 72;
    internal const int RevocationUnknown = 73;
    internal const int RevocationUnavailable = 74;
    internal const int ClientNameMismatch = 75;
    internal const int WrongKeyPurpose = 77;
    internal const int CertificateDigestNotAccepted = 78;
    internal const int ChecksumMissing = 79;
    internal const int SignedDigestNotAccepted = 80;
}
