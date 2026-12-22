using System.Formats.Asn1;
using System.Globalization;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The SPNEGO tokens (RFC 4178 4.2), of which the native library only ever sees what <see cref="NegotiationToken"/> encoded
/// itself: tokens are validated here first.
/// </summary>
internal static class NegotiationToken
{
    internal const string NtlmOid = "1.3.6.1.4.1.311.2.2.10";

    private const string SpnegoOid = "1.3.6.1.5.5.2";
    private const int MaxMechanisms = 32;

    private static readonly Asn1Tag s_application = new(TagClass.Application, 0, isConstructed: true);

    /// <summary>
    /// The client's first token, with its list of mechanisms and its first mechanism token, and without what the library does
    /// not use.
    /// </summary>
    internal static byte[] ReencodeInit(ReadOnlyMemory<byte> token)
    {
        var (mechanisms, mechToken) = ParseInit(token);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(s_application))
        {
            writer.WriteObjectIdentifier(SpnegoOid);
            using (writer.PushSequence(Tag(0)))
            using (writer.PushSequence())
            {
                using (writer.PushSequence(Tag(0)))
                using (writer.PushSequence())
                {
                    foreach (var mechanism in mechanisms)
                    {
                        writer.WriteObjectIdentifier(mechanism);
                    }
                }

                WriteOctets(writer, 2, mechToken);
            }
        }

        return writer.Encode();
    }

    /// <summary>The mechanisms of a first token, by preference, and the token of the first one.</summary>
    internal static (List<string> Mechanisms, byte[]? Token) ParseInit(ReadOnlyMemory<byte> token) => Guard(() =>
    {
        var outer = new AsnReader(token, AsnEncodingRules.BER);
        var application = outer.ReadSequence(s_application);
        outer.ThrowIfNotEmpty();
        if (application.ReadObjectIdentifier() != SpnegoOid)
        {
            throw new AsnContentException("the mechanism is not SPNEGO");
        }

        var init = application.ReadSequence(Tag(0));
        application.ThrowIfNotEmpty();
        var fields = init.ReadSequence();
        init.ThrowIfNotEmpty();

        var mechanisms = new List<string>();
        var list = Enter(fields, 0) ?? throw new AsnContentException("the list of mechanisms is missing");
        var items = list.ReadSequence();
        list.ThrowIfNotEmpty();
        while (items.HasData)
        {
            mechanisms.Add(CheckOid(items.ReadObjectIdentifier()));
            if (mechanisms.Count > MaxMechanisms)
            {
                throw new AsnContentException("the list of mechanisms is too long");
            }
        }

        // reqFlags, which is integrity protected by nothing and to be ignored.
        _ = Enter(fields, 1);

        // What follows is a mechListMIC, which means nothing yet, or the hints of MS-SPNG 2.2.1.
        return (mechanisms, ReadOctets(fields, 2));
    });

    internal static T Guard<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (AsnContentException e)
        {
            throw new SecurityContextException(
                SecurityError.InvalidToken, "the peer's SPNEGO token is malformed", innerException: e);
        }
    }

    /// <summary>Refuses the object identifiers that the library cannot represent: no mechanism has one.</summary>
    internal static string CheckOid(string oid)
    {
        var arcs = oid.Split('.');
        for (var i = 0; i < arcs.Length; i++)
        {
            var max = i switch { 0 => 2, 1 => 39, _ => int.MaxValue };
            if (!int.TryParse(arcs[i], NumberStyles.None, CultureInfo.InvariantCulture, out var arc) || arc > max)
            {
                throw new AsnContentException("a mechanism's object identifier is out of range");
            }
        }

        return oid;
    }

    /// <summary>Enters the explicit context tag, when that is the next field.</summary>
    internal static AsnReader? Enter(AsnReader fields, int tag) =>
        fields.HasData && fields.PeekTag().HasSameClassAndValue(Tag(tag)) ? fields.ReadSequence(Tag(tag)) : null;

    internal static byte[]? ReadOctets(AsnReader fields, int tag)
    {
        if (Enter(fields, tag) is not { } field)
        {
            return null;
        }

        var value = field.ReadOctetString();
        field.ThrowIfNotEmpty();
        return value;
    }

    internal static void WriteOctets(AsnWriter writer, int tag, byte[]? value)
    {
        if (value is not null)
        {
            using (writer.PushSequence(Tag(tag)))
            {
                writer.WriteOctetString(value);
            }
        }
    }

    internal static Asn1Tag Tag(int value) => new(TagClass.ContextSpecific, value, isConstructed: true);
}

/// <summary>A SPNEGO <c>NegTokenResp</c> (RFC 4178 4.2.2).</summary>
internal readonly record struct NegotiationResponse(
    NegotiationState? State, string? Mechanism, byte[]? ResponseToken, byte[]? MechListMic)
{
    private static readonly Asn1Tag s_response = NegotiationToken.Tag(1);

    internal static NegotiationResponse Parse(ReadOnlyMemory<byte> token) => NegotiationToken.Guard(() =>
    {
        var outer = new AsnReader(token, AsnEncodingRules.BER);
        var response = outer.ReadSequence(s_response);
        outer.ThrowIfNotEmpty();
        var fields = response.ReadSequence();
        response.ThrowIfNotEmpty();

        NegotiationState? state = null;
        if (NegotiationToken.Enter(fields, 0) is { } stateField)
        {
            state = stateField.ReadEnumeratedValue<NegotiationState>();
            stateField.ThrowIfNotEmpty();
        }

        string? mechanism = null;
        if (NegotiationToken.Enter(fields, 1) is { } mechanismField)
        {
            mechanism = NegotiationToken.CheckOid(mechanismField.ReadObjectIdentifier());
            mechanismField.ThrowIfNotEmpty();
        }

        var responseToken = NegotiationToken.ReadOctets(fields, 2);
        var mic = NegotiationToken.ReadOctets(fields, 3);
        fields.ThrowIfNotEmpty();
        return new NegotiationResponse(state, mechanism, responseToken, mic);
    });

    internal byte[] Encode()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(s_response))
        using (writer.PushSequence())
        {
            if (State is { } state)
            {
                using (writer.PushSequence(NegotiationToken.Tag(0)))
                {
                    writer.WriteEnumeratedValue(state);
                }
            }

            if (Mechanism is not null)
            {
                using (writer.PushSequence(NegotiationToken.Tag(1)))
                {
                    writer.WriteObjectIdentifier(Mechanism);
                }
            }

            NegotiationToken.WriteOctets(writer, 2, ResponseToken);
            NegotiationToken.WriteOctets(writer, 3, MechListMic);
        }

        return writer.Encode();
    }
}

/// <summary>The <c>negState</c> of a <c>NegTokenResp</c>.</summary>
internal enum NegotiationState
{
    AcceptCompleted = 0,
    AcceptIncomplete = 1,
    Reject = 2,
    RequestMic = 3,
}
