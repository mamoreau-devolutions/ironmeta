namespace Devolutions.IronLdap.Pdu;

/// <summary><c>protocolOp</c>: the operation an <see cref="LdapMessage"/> carries (RFC 4511 section 4.2).</summary>
public abstract record ProtocolOp
{
    private protected ProtocolOp()
    {
    }

    /// <summary>The identifier of the operation.</summary>
    public abstract BerTag Tag { get; }

    /// <summary>The name of the operation in RFC 4511, for logs and errors.</summary>
    public abstract string Name { get; }

    public void Encode(BerWriter destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (!Tag.IsConstructed)
        {
            EncodeContents(destination);
            return;
        }

        using var contents = destination.WriteConstructed(Tag);
        EncodeContents(destination);
    }

    /// <summary>Writes what is inside a constructed operation, or the whole of a primitive one.</summary>
    internal abstract void EncodeContents(BerWriter destination);

    internal static ProtocolOp Decode(ref BerReader source)
    {
        var contents = source.ReadElement(out var tag);
        if (tag.Class != BerTagClass.Application)
        {
            throw new LdapFormatException($"{tag} is not an operation");
        }

        // The unbind, delete and abandon requests are the primitive ones.
        var constructed = tag.Number is not (2 or 10 or 16);
        if (tag.IsConstructed != constructed)
        {
            throw BerReader.UnexpectedTag(tag with { IsConstructed = constructed }, tag);
        }

        return tag.Number switch
        {
            0 => BindRequest.DecodeContents(ref contents),
            1 => BindResponse.DecodeContents(ref contents),
            // NULL contents; tolerates trailing bytes as other implementations do.
            2 => new UnbindRequest(),
            3 => SearchRequest.DecodeContents(ref contents),
            4 => SearchResultEntry.DecodeContents(ref contents),
            5 => new SearchResultDone(LdapResult.DecodeComponents(ref contents)),
            6 => ModifyRequest.DecodeContents(ref contents),
            7 => new ModifyResponse(LdapResult.DecodeComponents(ref contents)),
            8 => AddRequest.DecodeContents(ref contents),
            9 => new AddResponse(LdapResult.DecodeComponents(ref contents)),
            10 => new DelRequest(BerReader.DecodeUtf8(contents.ReadRemaining())),
            11 => new DelResponse(LdapResult.DecodeComponents(ref contents)),
            12 => ModifyDnRequest.DecodeContents(ref contents),
            13 => new ModifyDnResponse(LdapResult.DecodeComponents(ref contents)),
            14 => CompareRequest.DecodeContents(ref contents),
            15 => new CompareResponse(LdapResult.DecodeComponents(ref contents)),
            16 => new AbandonRequest(
                Wire.CheckMaxInt(BerReader.DecodeInteger(contents.ReadRemaining()), "AbandonRequest")),
            19 => new SearchResultReference(Wire.ReadStrings(ref contents)),
            23 => ExtendedRequest.DecodeContents(ref contents),
            24 => ExtendedResponse.DecodeContents(ref contents),
            25 => IntermediateResponse.DecodeContents(ref contents),
            _ => throw new LdapFormatException($"unknown operation {tag}"),
        };
    }
}

/// <summary>A response with an <see cref="LdapResult"/>: every one but search entries, references and intermediate
/// responses.</summary>
public abstract record ResultResponse : ProtocolOp
{
    private protected ResultResponse(LdapResult result)
    {
        Result = result;
    }

    public LdapResult Result { get; init; }

    internal override void EncodeContents(BerWriter destination) => Result.EncodeComponents(destination);
}

/// <summary><c>UnbindRequest [APPLICATION 2]</c>: the client closes the connection.</summary>
public sealed record UnbindRequest : ProtocolOp
{
    public override BerTag Tag => BerTag.Application(2, false);

    public override string Name => "UnbindRequest";

    internal override void EncodeContents(BerWriter destination) => destination.WriteNull(Tag);
}

/// <summary><c>SearchResultDone [APPLICATION 5]</c>: the last response of a search.</summary>
public sealed record SearchResultDone(LdapResult Result) : ResultResponse(Result)
{
    public override BerTag Tag => BerTag.Application(5, true);

    public override string Name => "SearchResultDone";
}

/// <summary><c>ModifyResponse [APPLICATION 7]</c>.</summary>
public sealed record ModifyResponse(LdapResult Result) : ResultResponse(Result)
{
    public override BerTag Tag => BerTag.Application(7, true);

    public override string Name => "ModifyResponse";
}

/// <summary><c>AddResponse [APPLICATION 9]</c>.</summary>
public sealed record AddResponse(LdapResult Result) : ResultResponse(Result)
{
    public override BerTag Tag => BerTag.Application(9, true);

    public override string Name => "AddResponse";
}

/// <summary><c>DelResponse [APPLICATION 11]</c>.</summary>
public sealed record DelResponse(LdapResult Result) : ResultResponse(Result)
{
    public override BerTag Tag => BerTag.Application(11, true);

    public override string Name => "DelResponse";
}

/// <summary><c>ModifyDNResponse [APPLICATION 13]</c>.</summary>
public sealed record ModifyDnResponse(LdapResult Result) : ResultResponse(Result)
{
    public override BerTag Tag => BerTag.Application(13, true);

    public override string Name => "ModifyDNResponse";
}

/// <summary>
/// <c>CompareResponse [APPLICATION 15]</c>: <c>compareTrue</c> or <c>compareFalse</c> when the comparison was made.
/// </summary>
public sealed record CompareResponse(LdapResult Result) : ResultResponse(Result)
{
    public override BerTag Tag => BerTag.Application(15, true);

    public override string Name => "CompareResponse";
}
