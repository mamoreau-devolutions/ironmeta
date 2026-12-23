using System.Formats.Asn1;
using Devolutions.IronSspi.Kerberos;

namespace Devolutions.IronSspi.KdcServer;

/// <summary>An AS-REQ or a TGS-REQ (RFC 4120 5.4.1) as a KDC reads it.</summary>
internal sealed record KdcRequestMessage
{
    /// <summary><see cref="KdcRequest.Authentication"/> or <see cref="KdcRequest.TicketGranting"/>.</summary>
    internal required int Kind { get; init; }

    internal required int Version { get; init; }

    /// <summary>What the message says again of its <see cref="Kind"/>.</summary>
    internal required int MessageType { get; init; }

    internal required List<PreAuthenticationData> Data { get; init; }

    /// <summary>The rest as the client sent it, which is what it has signed.</summary>
    internal required ReadOnlyMemory<byte> Body { get; init; }

    internal required uint Options { get; init; }

    internal required PrincipalName? Client { get; init; }

    internal required string Realm { get; init; }

    internal required PrincipalName? Service { get; init; }

    internal required DateTimeOffset? From { get; init; }

    internal required DateTimeOffset Till { get; init; }

    /// <summary>The number as the client encoded it: some have it as a signed one.</summary>
    internal required ReadOnlyMemory<byte> Nonce { get; init; }

    internal required List<int> EncryptionTypes { get; init; }

    /// <summary>The addresses of the client, encoded; null when it has none.</summary>
    internal required ReadOnlyMemory<byte>? Addresses { get; init; }

    /// <summary>Each one encoded.</summary>
    internal required List<ReadOnlyMemory<byte>> AdditionalTickets { get; init; }

    internal static KdcRequestMessage Decode(ReadOnlyMemory<byte> message)
    {
        var kind = KerberosAsn.GetMessageType(message.Span) ?? 0;
        var fields = KerberosAsn.ReadMessage(message, KdcRequest.Authentication, KdcRequest.TicketGranting);
        var version = fields.ReadInt32(1);
        var type = fields.ReadInt32(2);
        var data = fields.Enter(3) is { } items ? PreAuthenticationData.Read(KerberosAsn.ReadOnly(items)) : [];
        var field = fields.EnterRequired(4);
        var encoded = field.ReadEncodedValue();
        field.ThrowIfNotEmpty();
        fields.ThrowIfNotEmpty();

        var body = KerberosAsn.ReadSequence(encoded);
        var request = new KdcRequestMessage
        {
            Kind = kind,
            Version = version,
            MessageType = type,
            Data = data,
            Body = encoded,
            Options = body.ReadFlags(0),
            Client = body.HasField(1) ? PrincipalName.Read(body, 1) : null,
            Realm = body.ReadText(2),
            Service = body.HasField(3) ? PrincipalName.Read(body, 3) : null,
            From = body.ReadOptionalTime(4),
            Till = body.ReadTime(5),
            Nonce = ReadNonce(body),
            EncryptionTypes = KerberosAsn.ReadList(body.EnterSequence(8), ReadType),
            Addresses = ReadAddresses(body),
            AdditionalTickets = ReadTickets(body),
        };
        body.ThrowIfNotEmpty();
        return request;
    }

    private static ReadOnlyMemory<byte> ReadNonce(AsnReader body)
    {
        // Until when the ticket can be renewed, which it cannot.
        body.Skip(6);
        _ = body.Clone().ReadUInt32(7);
        return body.EnterRequired(7).ReadEncodedValue();
    }

    /// <summary>A type that is too big for one is just one more that is not supported.</summary>
    private static int ReadType(AsnReader items)
    {
        if (items.TryReadInt32(out var type))
        {
            return type;
        }

        _ = items.ReadIntegerBytes();
        return 0;
    }

    private static ReadOnlyMemory<byte>? ReadAddresses(AsnReader body)
    {
        if (body.Enter(9) is not { } field)
        {
            return null;
        }

        var encoded = field.PeekEncodedValue();
        _ = KerberosAsn.ReadList(KerberosAsn.ReadOnly(field), static items =>
        {
            var address = items.ReadSequence();
            _ = address.ReadInt32(0);
            _ = address.ReadOctets(1);
            address.ThrowIfNotEmpty();
            return true;
        });
        return encoded;
    }

    private static List<ReadOnlyMemory<byte>> ReadTickets(AsnReader body)
    {
        // Authorization data, which would go into the ticket for the service: the ticket says that it has none.
        body.Skip(10);
        return body.Enter(11) is { } field
            ? KerberosAsn.ReadList(KerberosAsn.ReadOnly(field), static items => items.ReadEncodedValue())
            : [];
    }
}
