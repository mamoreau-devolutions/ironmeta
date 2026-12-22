namespace Devolutions.IronLdap.Pdu;

/// <summary>The OIDs of the extended operations, including those of Active Directory (MS-ADTS 3.1.1.3.4.2).</summary>
public static class ExtendedOids
{
    /// <summary>StartTLS (RFC 4511 section 4.14): <c>LDAP_SERVER_START_TLS_OID</c>.</summary>
    public const string StartTls = "1.3.6.1.4.1.1466.20037";

    /// <summary>
    /// Notice of Disconnection (RFC 4511 section 4.4.1): the <c>responseName</c> of an unsolicited notification.
    /// </summary>
    public const string NoticeOfDisconnection = "1.3.6.1.4.1.1466.20036";

    /// <summary>"Who am I?" (RFC 4532): <c>LDAP_SERVER_WHO_AM_I_OID</c>.</summary>
    public const string WhoAmI = "1.3.6.1.4.1.4203.1.11.3";

    /// <summary>Password modify (RFC 3062).</summary>
    public const string PasswordModify = "1.3.6.1.4.1.4203.1.11.1";

    /// <summary>Cancel (RFC 3909).</summary>
    public const string Cancel = "1.3.6.1.1.8";

    /// <summary>Refresh of a dynamic object (RFC 2589): <c>LDAP_TTL_REFRESH_OID</c>.</summary>
    public const string TtlRefresh = "1.3.6.1.4.1.1466.101.119.1";

    /// <summary>Fast concurrent bind mode: <c>LDAP_SERVER_FAST_BIND_OID</c>.</summary>
    public const string FastBind = "1.2.840.113556.1.4.1781";

    /// <summary>Batched requests: <c>LDAP_SERVER_BATCH_REQUEST_OID</c>.</summary>
    public const string BatchRequest = "1.2.840.113556.1.4.2212";
}

/// <summary><c>ExtendedRequest [APPLICATION 23]</c>.</summary>
/// <param name="RequestName"><c>requestName [0]</c>: the OID of the operation.</param>
/// <param name="RequestValue"><c>requestValue [1]</c>.</param>
public sealed record ExtendedRequest(string RequestName, byte[]? RequestValue = null) : ProtocolOp
{
    private static readonly BerTag NameTag = BerTag.Context(0, false);
    private static readonly BerTag ValueTag = BerTag.Context(1, false);

    public override BerTag Tag => BerTag.Application(23, true);

    public override string Name => "ExtendedRequest";

    /// <summary>StartTLS.</summary>
    public static ExtendedRequest StartTls() => new(ExtendedOids.StartTls);

    /// <summary>"Who am I?": the response value is the <c>authzId</c> of the connection.</summary>
    public static ExtendedRequest WhoAmI() => new(ExtendedOids.WhoAmI);

    /// <summary>Puts the connection in fast concurrent bind mode.</summary>
    public static ExtendedRequest FastBind() => new(ExtendedOids.FastBind);

    /// <summary>Cancels the operation with message ID <paramref name="messageId"/>.</summary>
    public static ExtendedRequest Cancel(int messageId) =>
        new(ExtendedOids.Cancel, Wire.EncodeSequence(d => d.WriteMaxInt(messageId, "cancelID")));

    /// <summary>
    /// Refreshes the time to live, in seconds, of the dynamic object <paramref name="entryName"/>; the response carries
    /// a <see cref="TtlRefreshResponse"/>.
    /// </summary>
    public static ExtendedRequest TtlRefresh(string entryName, uint requestTtl) => new(
        ExtendedOids.TtlRefresh,
        Wire.EncodeSequence(d =>
        {
            d.WriteString(BerTag.Context(0, false), entryName);
            d.WriteInteger(BerTag.Context(1, false), requestTtl);
        }));

    /// <summary>
    /// Changes a password (RFC 3062); the response may carry a <see cref="PasswordModifyResponse"/>.
    /// </summary>
    /// <param name="userIdentity"><c>userIdentity [0]</c>: the user, or the bound user when null.</param>
    /// <param name="oldPassword"><c>oldPasswd [1]</c>.</param>
    /// <param name="newPassword"><c>newPasswd [2]</c>: the server generates one when null.</param>
    public static ExtendedRequest PasswordModify(string? userIdentity, byte[]? oldPassword, byte[]? newPassword) => new(
        ExtendedOids.PasswordModify,
        Wire.EncodeSequence(d =>
        {
            if (userIdentity is not null)
            {
                d.WriteString(BerTag.Context(0, false), userIdentity);
            }

            if (oldPassword is not null)
            {
                d.WriteOctetString(BerTag.Context(1, false), oldPassword);
            }

            if (newPassword is not null)
            {
                d.WriteOctetString(BerTag.Context(2, false), newPassword);
            }
        }));

    /// <summary>
    /// Runs <paramref name="messages"/> as one batch (MS-ADTS 3.1.1.3.4.2.5); the response carries a
    /// <see cref="BatchResponse"/>. A domain controller runs searches, adds, modifies and deletes (any other operation
    /// refuses the whole batch with <c>unwillingToPerform</c>), in order, until one fails: then it undoes the changes
    /// of the batch, and the batch itself still succeeds. Each response keeps the message ID of its request.
    /// </summary>
    public static ExtendedRequest Batch(IReadOnlyList<LdapMessage> messages) =>
        new(ExtendedOids.BatchRequest, BatchResponse.EncodeMessages(messages));

    /// <summary>The messages of a batch request.</summary>
    /// <exception cref="LdapFormatException">The value is not one of a batch request.</exception>
    public IReadOnlyList<LdapMessage> DecodeBatch()
    {
        var contents = Wire.Sequence(RequestValue, "BatchRequest");
        var messages = new List<LdapMessage>();
        while (!contents.IsEmpty)
        {
            messages.Add(BatchResponse.DecodeMessage(contents.ReadOctetString(BerTag.OctetString)));
        }

        return messages;
    }

    /// <summary>
    /// The value of a TTL refresh: the dynamic object's name and the time to live it asks for, in seconds.
    /// </summary>
    /// <exception cref="LdapFormatException">The value is not one of a TTL refresh.</exception>
    public (string EntryName, uint RequestTtl) DecodeTtlRefresh()
    {
        var contents = Wire.Sequence(RequestValue, "TtlRefreshRequest");
        return (
            contents.ReadString(BerTag.Context(0, false)),
            contents.ReadUInt32(BerTag.Context(1, false), "requestTtl"));
    }

    /// <summary>The value of a cancel request: the message ID to cancel.</summary>
    /// <exception cref="LdapFormatException">The value is not one of a cancel request.</exception>
    public int DecodeCancel()
    {
        var contents = Wire.Sequence(RequestValue, "CancelRequest");
        return Wire.ReadMaxInt(ref contents, "cancelID");
    }

    internal override void EncodeContents(BerWriter destination)
    {
        destination.WriteString(NameTag, RequestName);
        if (RequestValue is not null)
        {
            destination.WriteOctetString(ValueTag, RequestValue);
        }
    }

    internal static ExtendedRequest DecodeContents(ref BerReader source) =>
        new(source.ReadString(NameTag), Wire.ReadOptionalBytes(ref source, ValueTag));
}

/// <summary><c>ExtendedResponse [APPLICATION 24]</c>.</summary>
/// <param name="Result">The outcome.</param>
/// <param name="ResponseName"><c>responseName [10]</c>.</param>
/// <param name="ResponseValue"><c>responseValue [11]</c>.</param>
public sealed record ExtendedResponse(LdapResult Result, string? ResponseName = null, byte[]? ResponseValue = null)
    : ResultResponse(Result)
{
    private static readonly BerTag NameTag = BerTag.Context(10, false);
    private static readonly BerTag ValueTag = BerTag.Context(11, false);

    public override BerTag Tag => BerTag.Application(24, true);

    public override string Name => "ExtendedResponse";

    /// <summary>
    /// Whether this is the unsolicited Notice of Disconnection, after which the server closes the connection.
    /// </summary>
    public bool IsNoticeOfDisconnection => ResponseName == ExtendedOids.NoticeOfDisconnection;

    /// <summary>
    /// The <c>authzId</c> of a "Who am I?" response (<c>u:DOMAIN\user</c>, <c>dn:…</c>, or empty for anonymous).
    /// </summary>
    /// <exception cref="LdapFormatException">The value is not UTF-8.</exception>
    public string DecodeWhoAmI() => BerReader.DecodeUtf8(ResponseValue);

    internal override void EncodeContents(BerWriter destination)
    {
        Result.EncodeComponents(destination);
        if (ResponseName is not null)
        {
            destination.WriteString(NameTag, ResponseName);
        }

        if (ResponseValue is not null)
        {
            destination.WriteOctetString(ValueTag, ResponseValue);
        }
    }

    internal static ExtendedResponse DecodeContents(ref BerReader source) => new(
        LdapResult.DecodeComponents(ref source),
        Wire.ReadOptionalString(ref source, NameTag),
        Wire.ReadOptionalBytes(ref source, ValueTag));
}

/// <summary><c>IntermediateResponse [APPLICATION 25]</c>.</summary>
/// <param name="ResponseName"><c>responseName [0]</c>.</param>
/// <param name="ResponseValue"><c>responseValue [1]</c>.</param>
public sealed record IntermediateResponse(string? ResponseName = null, byte[]? ResponseValue = null) : ProtocolOp
{
    private static readonly BerTag NameTag = BerTag.Context(0, false);
    private static readonly BerTag ValueTag = BerTag.Context(1, false);

    public override BerTag Tag => BerTag.Application(25, true);

    public override string Name => "IntermediateResponse";

    internal override void EncodeContents(BerWriter destination)
    {
        if (ResponseName is not null)
        {
            destination.WriteString(NameTag, ResponseName);
        }

        if (ResponseValue is not null)
        {
            destination.WriteOctetString(ValueTag, ResponseValue);
        }
    }

    internal static IntermediateResponse DecodeContents(ref BerReader source) =>
        new(Wire.ReadOptionalString(ref source, NameTag), Wire.ReadOptionalBytes(ref source, ValueTag));
}

/// <summary>The value of a TTL refresh response.</summary>
/// <param name="ResponseTtl"><c>responseTtl [1]</c>: the time to live the server granted, in seconds.</param>
public sealed record TtlRefreshResponse(uint ResponseTtl)
{
    public byte[] EncodeValue() =>
        Wire.EncodeSequence(d => d.WriteInteger(BerTag.Context(1, false), ResponseTtl));

    public static TtlRefreshResponse Decode(ExtendedResponse response) =>
        new(Wire.Sequence(response.ResponseValue, nameof(TtlRefreshResponse))
            .ReadUInt32(BerTag.Context(1, false), "responseTtl"));
}

/// <summary>The value of a password modify response (RFC 3062).</summary>
/// <param name="GeneratedPassword"><c>genPasswd [0]</c>: the password the server generated.</param>
public sealed record PasswordModifyResponse(byte[]? GeneratedPassword)
{
    public static PasswordModifyResponse Decode(ExtendedResponse response)
    {
        if (response.ResponseValue is null)
        {
            return new PasswordModifyResponse((byte[]?)null);
        }

        var contents = Wire.Sequence(response.ResponseValue, nameof(PasswordModifyResponse));
        return new PasswordModifyResponse(Wire.ReadOptionalBytes(ref contents, BerTag.Context(0, false)));
    }
}

/// <summary>
/// The value of a batch response: the responses to the batched requests, in order. MS-ADTS 3.1.1.3.4.2.5 gives
/// <c>BatchRequestResponseValue ::= SEQUENCE of LDAPMessage</c>, but a domain controller wraps each message in an
/// <c>OCTET STRING</c>, as in the request: <see cref="EncodeValue"/> does the same, and <see cref="Decode"/> takes both
/// forms.
/// </summary>
public sealed record BatchResponse(IReadOnlyList<LdapMessage> Messages)
{
    /// <summary>
    /// The request that failed, which stopped the batch and undid its changes: its message ID, and its result. Null
    /// when every request succeeded.
    /// </summary>
    public (int MessageId, LdapResult Result)? Failure
    {
        get
        {
            foreach (var message in Messages)
            {
                if (message.ProtocolOp is ResultResponse { Result.IsSuccess: false } response
                    and not (BindResponse or ExtendedResponse))
                {
                    return (message.MessageId, response.Result);
                }
            }

            return null;
        }
    }

    public byte[] EncodeValue() => EncodeMessages(Messages);

    public static BatchResponse Decode(ExtendedResponse response)
    {
        var contents = Wire.Sequence(response.ResponseValue, nameof(BatchResponse));
        var messages = new List<LdapMessage>();
        while (!contents.IsEmpty)
        {
            messages.Add(contents.TryReadElement(BerTag.OctetString, out var wrapped)
                ? DecodeMessage(wrapped.ReadRemaining())
                : LdapMessage.Decode(ref contents));
        }

        return new BatchResponse(messages);
    }

    internal static byte[] EncodeMessages(IReadOnlyList<LdapMessage> messages) => Wire.EncodeSequence(d =>
    {
        foreach (var message in messages)
        {
            d.WriteOctetString(BerTag.OctetString, message.Encode());
        }
    });

    internal static LdapMessage DecodeMessage(ReadOnlySpan<byte> bytes)
    {
        var reader = new BerReader(bytes);
        var message = LdapMessage.Decode(ref reader);
        return reader.IsEmpty ? message : throw new LdapFormatException("unexpected bytes after a batched message");
    }
}
