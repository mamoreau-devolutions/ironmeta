namespace Devolutions.IronLdap.Pdu;

/// <summary>The value of one kind of control.</summary>
public interface IControlValue<TSelf>
    where TSelf : IControlValue<TSelf>
{
    /// <summary>The OID the control is sent with.</summary>
    static abstract string Oid { get; }

    /// <summary>Encodes the <c>controlValue</c>; null for a control sent without one.</summary>
    byte[]? EncodeValue();

    /// <summary>Decodes the <c>controlValue</c>, null when the control has none.</summary>
    /// <exception cref="LdapFormatException">The value is malformed, or missing.</exception>
    static abstract TSelf DecodeValue(byte[]? value);

    /// <summary>Whether a control with this OID carries this value.</summary>
    static virtual bool MatchesOid(string oid) => oid == TSelf.Oid;
}

/// <summary>
/// <c>Control</c> (RFC 4511 section 4.1.11): an OID, a criticality and an optional value, attached to a request or
/// response.
/// </summary>
/// <param name="ControlType">The control's OID.</param>
/// <param name="Criticality">
/// When set, a server that does not support the control fails the operation with <c>unavailableCriticalExtension</c>
/// rather than ignoring the control.
/// </param>
/// <param name="ControlValue">The value as it travels.</param>
public sealed record Control(string ControlType, bool Criticality = false, byte[]? ControlValue = null)
{
    /// <summary>Builds the control carrying <paramref name="value"/>.</summary>
    public static Control Create<T>(T value, bool criticality = false)
        where T : IControlValue<T> => new(T.Oid, criticality, value.EncodeValue());

    /// <summary>Whether this control has the OID of <typeparamref name="T"/>.</summary>
    public bool Is<T>()
        where T : IControlValue<T> => T.MatchesOid(ControlType);

    /// <summary>Decodes the value of this control, or returns null when it is another control.</summary>
    public T? ValueAs<T>()
        where T : class, IControlValue<T> => Is<T>() ? T.DecodeValue(ControlValue) : null;

    public void Encode(BerWriter destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        using var control = destination.WriteConstructed(BerTag.Sequence);
        destination.WriteString(BerTag.OctetString, ControlType);

        // DEFAULT FALSE: omitted when false.
        if (Criticality)
        {
            destination.WriteBoolean(BerTag.Boolean, true);
        }

        if (ControlValue is not null)
        {
            destination.WriteOctetString(BerTag.OctetString, ControlValue);
        }
    }

    public static Control Decode(ref BerReader source)
    {
        var contents = source.ReadElement(BerTag.Sequence);
        return new Control(
            contents.ReadString(BerTag.OctetString),
            contents.NextIs(BerTag.Boolean) && contents.ReadBoolean(BerTag.Boolean),
            Wire.ReadOptionalBytes(ref contents, BerTag.OctetString));
    }
}

public static class ControlExtensions
{
    /// <summary>Finds the control of kind <typeparamref name="T"/> and decodes its value.</summary>
    /// <exception cref="LdapFormatException">
    /// The value is malformed, or there are two of them. Neither says which one counts, and one page of a search can say
    /// that there is another while the other says that it is the last.
    /// </exception>
    public static T? Find<T>(this IEnumerable<Control> controls)
        where T : class, IControlValue<T>
    {
        ArgumentNullException.ThrowIfNull(controls);
        Control? found = null;
        foreach (var control in controls.Where(c => c.Is<T>()))
        {
            found = found is null
                ? control
                : throw new LdapFormatException($"the control {control.ControlType} is there twice");
        }

        return found?.ValueAs<T>();
    }
}

/// <summary>The OIDs of the controls defined by RFCs, and of the virtual list view.</summary>
public static class ControlOids
{
    /// <summary>RFC 2696: <c>LDAP_PAGED_RESULT_OID_STRING</c>.</summary>
    public const string PagedResults = "1.2.840.113556.1.4.319";

    /// <summary>RFC 3296.</summary>
    public const string ManageDsaIt = "2.16.840.1.113730.3.4.2";

    /// <summary>RFC 2891: <c>LDAP_SERVER_SORT_OID</c>.</summary>
    public const string SortRequest = "1.2.840.113556.1.4.473";

    /// <summary>RFC 2891: <c>LDAP_SERVER_RESP_SORT_OID</c>.</summary>
    public const string SortResponse = "1.2.840.113556.1.4.474";

    /// <summary><c>LDAP_CONTROL_VLVREQUEST</c>.</summary>
    public const string VlvRequest = "2.16.840.1.113730.3.4.9";

    /// <summary><c>LDAP_CONTROL_VLVRESPONSE</c>.</summary>
    public const string VlvResponse = "2.16.840.1.113730.3.4.10";

    /// <summary>RFC 4370.</summary>
    public const string ProxiedAuthorization = "2.16.840.1.113730.3.4.18";

    /// <summary>RFC 4528.</summary>
    public const string Assertion = "1.3.6.1.1.12";
}

/// <summary>
/// Paged results (RFC 2696), as a request and as a response control. In a request, <paramref name="Size"/> is the page
/// size and <paramref name="Cookie"/> is empty on the first search, then the cookie of the previous response. In a
/// response,
/// <paramref name="Size"/> is the server's estimate of the result set size (or 0), and an empty cookie means that there
/// are no more pages.
/// </summary>
public sealed record PagedResults(int Size, byte[] Cookie) : IControlValue<PagedResults>
{
    public static string Oid => ControlOids.PagedResults;

    public static PagedResults FirstPage(int size) => new(size, []);

    public bool HasMore => Cookie.Length > 0;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        d.WriteMaxInt(Size, "size");
        d.WriteOctetString(BerTag.OctetString, Cookie);
    });

    public static PagedResults DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(PagedResults));
        return new PagedResults(
            Wire.ReadMaxInt(ref contents, "size"),
            contents.ReadOctetString(BerTag.OctetString).ToArray());
    }
}

/// <summary>ManageDsaIT (RFC 3296): referral and alias objects are treated as normal entries.</summary>
public sealed record ManageDsaIt : IControlValue<ManageDsaIt>
{
    public static string Oid => ControlOids.ManageDsaIt;

    public byte[]? EncodeValue() => null;

    public static ManageDsaIt DecodeValue(byte[]? value) => new();
}

/// <summary>One key of a sort request.</summary>
/// <param name="AttributeType">The attribute to sort on.</param>
/// <param name="OrderingRule">
/// <c>orderingRule [0]</c>: the OID of a matching rule (a locale for Active Directory).
/// </param>
/// <param name="ReverseOrder"><c>reverseOrder [1]</c>.</param>
public sealed record SortKey(string AttributeType, string? OrderingRule = null, bool ReverseOrder = false);

/// <summary>Server-side sorting request (RFC 2891). Active Directory sorts on one key only.</summary>
public sealed record SortRequest(params IReadOnlyList<SortKey> Keys) : IControlValue<SortRequest>
{
    public static string Oid => ControlOids.SortRequest;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        foreach (var key in Keys)
        {
            using var sequence = d.WriteConstructed(BerTag.Sequence);
            d.WriteString(BerTag.OctetString, key.AttributeType);
            if (key.OrderingRule is not null)
            {
                d.WriteString(BerTag.Context(0, false), key.OrderingRule);
            }

            if (key.ReverseOrder)
            {
                d.WriteBoolean(BerTag.Context(1, false), true);
            }
        }
    });

    public static SortRequest DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(SortRequest));
        var keys = new List<SortKey>();
        while (!contents.IsEmpty)
        {
            var key = contents.ReadElement(BerTag.Sequence);
            keys.Add(new SortKey(
                key.ReadString(BerTag.OctetString),
                Wire.ReadOptionalString(ref key, BerTag.Context(0, false)),
                key.NextIs(BerTag.Context(1, false)) && key.ReadBoolean(BerTag.Context(1, false))));
        }

        return new SortRequest(keys);
    }
}

/// <summary>Server-side sorting response (RFC 2891).</summary>
/// <param name="SortResult">A result code (<c>success</c>, <c>unwillingToPerform</c>, …).</param>
/// <param name="AttributeType"><c>attributeType [0]</c>: the attribute that caused the failure.</param>
public sealed record SortResponse(ResultCode SortResult, string? AttributeType = null) : IControlValue<SortResponse>
{
    public static string Oid => ControlOids.SortResponse;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        SortResult.Write(d);
        if (AttributeType is not null)
        {
            d.WriteString(BerTag.Context(0, false), AttributeType);
        }
    });

    public static SortResponse DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(SortResponse));
        return new SortResponse(
            ResultCode.Read(ref contents),
            Wire.ReadOptionalString(ref contents, BerTag.Context(0, false)));
    }
}

/// <summary>The target of a virtual list view request.</summary>
public abstract record VlvTarget
{
    private protected VlvTarget()
    {
    }

    /// <summary>
    /// <c>byoffset [0]</c>: a 1-based position in a list of an estimated <paramref name="ContentCount"/> entries.
    /// </summary>
    public sealed record ByOffset(int Offset, int ContentCount) : VlvTarget;

    /// <summary><c>greaterThanOrEqual [1]</c>: the first entry whose sort key is at least this value.</summary>
    public sealed record GreaterThanOrEqual(byte[] Value) : VlvTarget;
}

/// <summary>
/// Virtual list view request (<c>LDAP_CONTROL_VLVREQUEST</c>, MS-ADTS 3.1.1.3.4.1.17). Needs a sort control.
/// </summary>
/// <param name="BeforeCount">How many entries to return before the target.</param>
/// <param name="AfterCount">How many entries to return after the target.</param>
/// <param name="Target">The entry the view is around.</param>
/// <param name="ContextId">
/// <c>contextID</c>: the one of the previous <see cref="VlvResponse"/> over the same list.
/// </param>
public sealed record VlvRequest(int BeforeCount, int AfterCount, VlvTarget Target, byte[]? ContextId = null)
    : IControlValue<VlvRequest>
{
    public static string Oid => ControlOids.VlvRequest;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        d.WriteMaxInt(BeforeCount, "beforeCount");
        d.WriteMaxInt(AfterCount, "afterCount");
        switch (Target)
        {
            case VlvTarget.ByOffset target:
                using (d.WriteConstructed(BerTag.Context(0, true)))
                {
                    d.WriteMaxInt(target.Offset, "offset");
                    d.WriteMaxInt(target.ContentCount, "contentCount");
                }

                break;
            case VlvTarget.GreaterThanOrEqual target:
                d.WriteOctetString(BerTag.Context(1, false), target.Value);
                break;
            default:
                throw new ArgumentException("a virtual list view needs a target");
        }

        if (ContextId is not null)
        {
            d.WriteOctetString(BerTag.OctetString, ContextId);
        }
    });

    public static VlvRequest DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(VlvRequest));
        var beforeCount = Wire.ReadMaxInt(ref contents, "beforeCount");
        var afterCount = Wire.ReadMaxInt(ref contents, "afterCount");
        VlvTarget target = contents.TryReadElement(BerTag.Context(0, true), out var offset)
            ? new VlvTarget.ByOffset(
                Wire.ReadMaxInt(ref offset, "offset"),
                Wire.ReadMaxInt(ref offset, "contentCount"))
            : new VlvTarget.GreaterThanOrEqual(contents.ReadOctetString(BerTag.Context(1, false)).ToArray());
        return new VlvRequest(
            beforeCount,
            afterCount,
            target,
            Wire.ReadOptionalBytes(ref contents, BerTag.OctetString));
    }
}

/// <summary>Virtual list view response (<c>LDAP_CONTROL_VLVRESPONSE</c>).</summary>
/// <param name="TargetPosition">The position of the target in the list.</param>
/// <param name="ContentCount">The server's estimate of the size of the list.</param>
/// <param name="Result">A result code (<c>success</c>, <c>sortControlMissing</c>, <c>offsetRangeError</c>, …).</param>
/// <param name="ContextId">What to give back in the next request over the same list.</param>
public sealed record VlvResponse(int TargetPosition, int ContentCount, ResultCode Result, byte[]? ContextId = null)
    : IControlValue<VlvResponse>
{
    public static string Oid => ControlOids.VlvResponse;

    public byte[]? EncodeValue() => Wire.EncodeSequence(d =>
    {
        d.WriteMaxInt(TargetPosition, "targetPosition");
        d.WriteMaxInt(ContentCount, "contentCount");
        Result.Write(d);
        if (ContextId is not null)
        {
            d.WriteOctetString(BerTag.OctetString, ContextId);
        }
    });

    public static VlvResponse DecodeValue(byte[]? value)
    {
        var contents = Wire.Sequence(value, nameof(VlvResponse));
        return new VlvResponse(
            Wire.ReadMaxInt(ref contents, "targetPosition"),
            Wire.ReadMaxInt(ref contents, "contentCount"),
            ResultCode.Read(ref contents),
            Wire.ReadOptionalBytes(ref contents, BerTag.OctetString));
    }
}

/// <summary>
/// Proxied authorization v2 (RFC 4370): performs the operation as another identity. Always critical.
/// </summary>
/// <param name="AuthzId">
/// An <c>authzId</c> (<c>dn:&lt;DN&gt;</c> or <c>u:&lt;user&gt;</c>), or empty for the anonymous identity.
/// </param>
public sealed record ProxiedAuthorization(string AuthzId) : IControlValue<ProxiedAuthorization>
{
    public static string Oid => ControlOids.ProxiedAuthorization;

    /// <summary>The value is the authzId itself, not BER.</summary>
    public byte[]? EncodeValue() => BerReader.StrictUtf8.GetBytes(AuthzId);

    public static ProxiedAuthorization DecodeValue(byte[]? value) =>
        new(BerReader.DecodeUtf8(Wire.Required(value, nameof(ProxiedAuthorization))));
}

/// <summary>Assertion (RFC 4528): performs the operation only if the target entry matches the filter.</summary>
public sealed record Assertion(Filter Filter) : IControlValue<Assertion>
{
    public static string Oid => ControlOids.Assertion;

    public byte[]? EncodeValue()
    {
        var writer = new BerWriter();
        Filter.Encode(writer);
        return writer.ToArray();
    }

    public static Assertion DecodeValue(byte[]? value)
    {
        var reader = new BerReader(Wire.Required(value, nameof(Assertion)));
        var filter = Filter.Decode(ref reader);
        return reader.IsEmpty
            ? new Assertion(filter)
            : throw new LdapFormatException("unexpected bytes after the assertion filter");
    }
}
