using System.Formats.Asn1;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Negotiate;

/// <summary>The <c>negState</c> of a <see cref="SpnegoResponse"/>.</summary>
internal enum SpnegoState
{
    AcceptCompleted = 0,
    AcceptIncomplete = 1,
    Reject = 2,
    RequestMic = 3,
}

/// <summary>
/// What the tokens of SPNEGO (RFC 4178 4.2) have in common. They are read as BER, and written as DER.
/// </summary>
internal static class SpnegoToken
{
    internal const string NtlmOid = "1.3.6.1.4.1.311.2.2.10";

    /// <summary>
    /// In bytes, more than any mechanism has: an identifier takes a time that grows with the square of its size.
    /// </summary>
    private const int MaxOidLength = 64;

    /// <summary>Enters the explicit context tag, when that is the next field.</summary>
    internal static AsnReader? Enter(AsnReader fields, int tag) =>
        fields.HasData && fields.PeekTag().HasSameClassAndValue(Tag(tag)) ? fields.ReadSequence(Tag(tag)) : null;

    internal static string ReadOid(AsnReader reader) => reader.PeekEncodedValue().Length <= MaxOidLength
        ? reader.ReadObjectIdentifier()
        : throw new WireFormatException("the object identifier of a mechanism is too long");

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

/// <summary>The client's first token, a <c>NegTokenInit</c> in the framing of the GSS-API.</summary>
/// <param name="Mechanisms">The client's mechanisms, the one that it prefers first.</param>
/// <param name="MechToken">The first token of that one, which the client may leave out.</param>
internal sealed record SpnegoInit(IReadOnlyList<string> Mechanisms, byte[]? MechToken)
{
    private const string SpnegoOid = "1.3.6.1.5.5.2";
    private const int MaxMechanisms = 32;

    private static readonly Asn1Tag s_application = new(TagClass.Application, 0, isConstructed: true);

    /// <summary>The list in DER, which <c>mechListMIC</c> signs (RFC 4178 5).</summary>
    internal byte[] EncodeMechanisms()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        WriteMechanisms(writer);
        return writer.Encode();
    }

    internal byte[] Encode()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(s_application))
        {
            writer.WriteObjectIdentifier(SpnegoOid);
            using (writer.PushSequence(SpnegoToken.Tag(0)))
            using (writer.PushSequence())
            {
                using (writer.PushSequence(SpnegoToken.Tag(0)))
                {
                    WriteMechanisms(writer);
                }

                SpnegoToken.WriteOctets(writer, 2, MechToken);
            }
        }

        return writer.Encode();
    }

    internal static SpnegoInit Decode(ReadOnlyMemory<byte> token)
    {
        var outer = new AsnReader(token, AsnEncodingRules.BER);
        var application = outer.ReadSequence(s_application);
        outer.ThrowIfNotEmpty();
        if (SpnegoToken.ReadOid(application) != SpnegoOid)
        {
            throw new WireFormatException("the client's token is not one of SPNEGO");
        }

        var init = application.ReadSequence(SpnegoToken.Tag(0));
        application.ThrowIfNotEmpty();
        var fields = init.ReadSequence();
        init.ThrowIfNotEmpty();

        var list = SpnegoToken.Enter(fields, 0) ?? throw new WireFormatException("the client's list of mechanisms is missing");
        var items = list.ReadSequence();
        list.ThrowIfNotEmpty();
        var mechanisms = new List<string>();
        while (items.HasData)
        {
            if (mechanisms.Count == MaxMechanisms)
            {
                throw new WireFormatException("the client's list of mechanisms is too long");
            }

            mechanisms.Add(SpnegoToken.ReadOid(items));
        }

        // reqFlags, which nothing protects and which is to be ignored.
        _ = SpnegoToken.Enter(fields, 1);

        // What follows is a mechListMIC, which means nothing yet, or the hints of MS-SPNG 2.2.1.
        return new SpnegoInit(mechanisms, SpnegoToken.ReadOctets(fields, 2));
    }

    private void WriteMechanisms(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            foreach (var mechanism in Mechanisms)
            {
                writer.WriteObjectIdentifier(mechanism);
            }
        }
    }
}

/// <summary>Every other token, a <c>NegTokenResp</c>.</summary>
internal sealed record SpnegoResponse(
    SpnegoState? State = null,
    string? Mechanism = null,
    byte[]? ResponseToken = null,
    byte[]? MechListMic = null)
{
    private static readonly Asn1Tag s_response = SpnegoToken.Tag(1);

    internal byte[] Encode()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(s_response))
        using (writer.PushSequence())
        {
            if (State is { } state)
            {
                using (writer.PushSequence(SpnegoToken.Tag(0)))
                {
                    writer.WriteEnumeratedValue(state);
                }
            }

            if (Mechanism is not null)
            {
                using (writer.PushSequence(SpnegoToken.Tag(1)))
                {
                    writer.WriteObjectIdentifier(Mechanism);
                }
            }

            SpnegoToken.WriteOctets(writer, 2, ResponseToken);
            SpnegoToken.WriteOctets(writer, 3, MechListMic);
        }

        return writer.Encode();
    }

    internal static SpnegoResponse Decode(ReadOnlyMemory<byte> token)
    {
        var outer = new AsnReader(token, AsnEncodingRules.BER);
        var response = outer.ReadSequence(s_response);
        outer.ThrowIfNotEmpty();
        var fields = response.ReadSequence();
        response.ThrowIfNotEmpty();

        SpnegoState? state = null;
        if (SpnegoToken.Enter(fields, 0) is { } stateField)
        {
            state = stateField.ReadEnumeratedValue<SpnegoState>();
            stateField.ThrowIfNotEmpty();
            if (state is < SpnegoState.AcceptCompleted or > SpnegoState.RequestMic)
            {
                throw new WireFormatException("the state of the SPNEGO token is unknown");
            }
        }

        string? mechanism = null;
        if (SpnegoToken.Enter(fields, 1) is { } mechanismField)
        {
            mechanism = SpnegoToken.ReadOid(mechanismField);
            mechanismField.ThrowIfNotEmpty();
        }

        var responseToken = SpnegoToken.ReadOctets(fields, 2);
        var mic = SpnegoToken.ReadOctets(fields, 3);
        fields.ThrowIfNotEmpty();
        return new SpnegoResponse(state, mechanism, responseToken, mic);
    }
}

/// <summary>A mechanism that one side of SPNEGO can use, under one of its object identifiers.</summary>
internal readonly record struct SpnegoMechanism(string Oid, Mechanism Mechanism);
