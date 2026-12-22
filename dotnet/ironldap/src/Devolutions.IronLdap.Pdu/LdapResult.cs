namespace Devolutions.IronLdap.Pdu;

/// <summary><c>LDAPResult</c>: the outcome of an operation, carried by every response.</summary>
public sealed record LdapResult
{
    private static readonly BerTag ReferralTag = BerTag.Context(3, true);

    public LdapResult()
    {
    }

    public LdapResult(ResultCode resultCode, string diagnosticMessage = "")
    {
        ResultCode = resultCode;
        DiagnosticMessage = diagnosticMessage;
    }

    public static LdapResult Success { get; } = new();

    public ResultCode ResultCode { get; init; }

    public string MatchedDn { get; init; } = "";

    public string DiagnosticMessage { get; init; } = "";

    /// <summary>
    /// <c>referral [3]</c>: LDAP URLs to retry the operation at, with the <c>referral</c> result code.
    /// </summary>
    public IReadOnlyList<string>? Referral { get; init; }

    public bool IsSuccess => ResultCode.IsSuccess;

    /// <summary>Writes the components, without an enclosing identifier (<c>COMPONENTS OF</c>).</summary>
    internal void EncodeComponents(BerWriter destination)
    {
        ResultCode.Write(destination);
        destination.WriteString(BerTag.OctetString, MatchedDn);
        destination.WriteString(BerTag.OctetString, DiagnosticMessage);
        if (Referral is not null)
        {
            using var referral = destination.WriteConstructed(ReferralTag);
            Wire.WriteStrings(destination, Referral);
        }
    }

    internal static LdapResult DecodeComponents(ref BerReader source)
    {
        var result = DecodeComponents(ref source, out var binary);
        return binary is null ? result : throw new LdapFormatException("matchedDN is not UTF-8");
    }

    /// <summary>
    /// Reads the components. A <c>matchedDN</c> that is not UTF-8, as in a Sicily bind response, goes to
    /// <paramref name="binaryMatchedDn"/>.
    /// </summary>
    internal static LdapResult DecodeComponents(ref BerReader source, out byte[]? binaryMatchedDn)
    {
        var resultCode = ResultCode.Read(ref source);
        var matchedDnBytes = source.ReadOctetString(BerTag.OctetString);
        var matchedDn = "";
        if (System.Text.Unicode.Utf8.IsValid(matchedDnBytes))
        {
            matchedDn = BerReader.DecodeUtf8(matchedDnBytes);
            binaryMatchedDn = null;
        }
        else
        {
            binaryMatchedDn = matchedDnBytes.ToArray();
        }

        return new LdapResult
        {
            ResultCode = resultCode,
            MatchedDn = matchedDn,
            DiagnosticMessage = source.ReadString(BerTag.OctetString),
            Referral = source.TryReadElement(ReferralTag, out var uris) ? Wire.ReadStrings(ref uris) : null,
        };
    }
}
