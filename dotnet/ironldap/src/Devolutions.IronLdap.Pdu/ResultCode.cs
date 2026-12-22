namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// <c>resultCode</c> of an <c>LDAPResult</c> (RFC 4511 section 4.1.9). Not an enum: servers return codes from extensions
/// (and Active Directory some of its own), and they must survive a round trip.
/// </summary>
public readonly record struct ResultCode(uint Value)
{
    public static ResultCode Success => new(0);

    public static ResultCode OperationsError => new(1);

    public static ResultCode ProtocolError => new(2);

    public static ResultCode TimeLimitExceeded => new(3);

    public static ResultCode SizeLimitExceeded => new(4);

    public static ResultCode CompareFalse => new(5);

    public static ResultCode CompareTrue => new(6);

    public static ResultCode AuthMethodNotSupported => new(7);

    public static ResultCode StrongerAuthRequired => new(8);

    public static ResultCode Referral => new(10);

    public static ResultCode AdminLimitExceeded => new(11);

    public static ResultCode UnavailableCriticalExtension => new(12);

    public static ResultCode ConfidentialityRequired => new(13);

    public static ResultCode SaslBindInProgress => new(14);

    public static ResultCode NoSuchAttribute => new(16);

    public static ResultCode UndefinedAttributeType => new(17);

    public static ResultCode InappropriateMatching => new(18);

    public static ResultCode ConstraintViolation => new(19);

    public static ResultCode AttributeOrValueExists => new(20);

    public static ResultCode InvalidAttributeSyntax => new(21);

    public static ResultCode NoSuchObject => new(32);

    public static ResultCode AliasProblem => new(33);

    public static ResultCode InvalidDnSyntax => new(34);

    public static ResultCode AliasDereferencingProblem => new(36);

    public static ResultCode InappropriateAuthentication => new(48);

    public static ResultCode InvalidCredentials => new(49);

    public static ResultCode InsufficientAccessRights => new(50);

    public static ResultCode Busy => new(51);

    public static ResultCode Unavailable => new(52);

    public static ResultCode UnwillingToPerform => new(53);

    public static ResultCode LoopDetect => new(54);

    /// <summary>VLV: a request without a sort control.</summary>
    public static ResultCode SortControlMissing => new(60);

    /// <summary>VLV: the requested offset is out of range.</summary>
    public static ResultCode OffsetRangeError => new(61);

    public static ResultCode NamingViolation => new(64);

    public static ResultCode ObjectClassViolation => new(65);

    public static ResultCode NotAllowedOnNonLeaf => new(66);

    public static ResultCode NotAllowedOnRdn => new(67);

    public static ResultCode EntryAlreadyExists => new(68);

    public static ResultCode ObjectClassModsProhibited => new(69);

    public static ResultCode AffectsMultipleDsas => new(71);

    public static ResultCode Other => new(80);

    /// <summary>Cancel operation (RFC 3909).</summary>
    public static ResultCode Canceled => new(118);

    public static ResultCode NoSuchOperation => new(119);

    public static ResultCode TooLate => new(120);

    public static ResultCode CannotCancel => new(121);

    /// <summary>Assertion control (RFC 4528).</summary>
    public static ResultCode AssertionFailed => new(122);

    /// <summary>Proxied authorization control (RFC 4370).</summary>
    public static ResultCode AuthorizationDenied => new(123);

    /// <summary>The name of the code in RFC 4511 (or the RFC that defines it), when known.</summary>
    public string? Name => Value switch
    {
        0 => "success",
        1 => "operationsError",
        2 => "protocolError",
        3 => "timeLimitExceeded",
        4 => "sizeLimitExceeded",
        5 => "compareFalse",
        6 => "compareTrue",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        10 => "referral",
        11 => "adminLimitExceeded",
        12 => "unavailableCriticalExtension",
        13 => "confidentialityRequired",
        14 => "saslBindInProgress",
        16 => "noSuchAttribute",
        17 => "undefinedAttributeType",
        18 => "inappropriateMatching",
        19 => "constraintViolation",
        20 => "attributeOrValueExists",
        21 => "invalidAttributeSyntax",
        32 => "noSuchObject",
        33 => "aliasProblem",
        34 => "invalidDNSyntax",
        36 => "aliasDereferencingProblem",
        48 => "inappropriateAuthentication",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        54 => "loopDetect",
        60 => "sortControlMissing",
        61 => "offsetRangeError",
        64 => "namingViolation",
        65 => "objectClassViolation",
        66 => "notAllowedOnNonLeaf",
        67 => "notAllowedOnRDN",
        68 => "entryAlreadyExists",
        69 => "objectClassModsProhibited",
        71 => "affectsMultipleDSAs",
        80 => "other",
        118 => "canceled",
        119 => "noSuchOperation",
        120 => "tooLate",
        121 => "cannotCancel",
        122 => "assertionFailed",
        123 => "authorizationDenied",
        _ => null,
    };

    public bool IsSuccess => Value == 0;

    public override string ToString() => Name is { } name ? $"{name} ({Value})" : $"result code {Value}";

    internal static ResultCode Read(ref BerReader source) => new(source.ReadUInt32(BerTag.Enumerated, "resultCode"));

    internal void Write(BerWriter destination) => destination.WriteInteger(BerTag.Enumerated, Value);
}
