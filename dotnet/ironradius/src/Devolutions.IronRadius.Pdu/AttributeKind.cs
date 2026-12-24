namespace Devolutions.IronRadius.Pdu;

/// <summary>The kind of an attribute, by its number (RFC 2865, RFC 2866, RFC 2869).</summary>
public readonly record struct AttributeKind(byte Value)
{
    public static AttributeKind UserName => new(1);
    public static AttributeKind UserPassword => new(2);
    public static AttributeKind ChapPassword => new(3);
    public static AttributeKind NasIpAddress => new(4);
    public static AttributeKind NasPort => new(5);
    public static AttributeKind ServiceType => new(6);
    public static AttributeKind FramedProtocol => new(7);
    public static AttributeKind FramedIpAddress => new(8);
    public static AttributeKind FramedIpNetmask => new(9);
    public static AttributeKind FilterId => new(11);
    public static AttributeKind ReplyMessage => new(18);
    public static AttributeKind State => new(24);
    public static AttributeKind Class => new(25);
    public static AttributeKind VendorSpecific => new(26);
    public static AttributeKind SessionTimeout => new(27);
    public static AttributeKind IdleTimeout => new(28);
    public static AttributeKind TerminationAction => new(29);
    public static AttributeKind CalledStationId => new(30);
    public static AttributeKind CallingStationId => new(31);
    public static AttributeKind NasIdentifier => new(32);
    public static AttributeKind ProxyState => new(33);
    public static AttributeKind AcctStatusType => new(40);
    public static AttributeKind AcctDelayTime => new(41);
    public static AttributeKind AcctInputOctets => new(42);
    public static AttributeKind AcctOutputOctets => new(43);
    public static AttributeKind AcctSessionId => new(44);
    public static AttributeKind AcctAuthentic => new(45);
    public static AttributeKind AcctSessionTime => new(46);
    public static AttributeKind AcctInputPackets => new(47);
    public static AttributeKind AcctOutputPackets => new(48);
    public static AttributeKind AcctTerminateCause => new(49);
    public static AttributeKind AcctMultiSessionId => new(50);
    public static AttributeKind AcctLinkCount => new(51);
    public static AttributeKind AcctInputGigawords => new(52);
    public static AttributeKind AcctOutputGigawords => new(53);
    public static AttributeKind EventTimestamp => new(55);
    public static AttributeKind ChapChallenge => new(60);
    public static AttributeKind NasPortType => new(61);
    public static AttributeKind TunnelPassword => new(69);
    public static AttributeKind Prompt => new(76);
    public static AttributeKind ConnectInfo => new(77);
    public static AttributeKind EapMessage => new(79);
    public static AttributeKind MessageAuthenticator => new(80);
    public static AttributeKind AcctInterimInterval => new(85);
    public static AttributeKind NasPortId => new(87);
    public static AttributeKind NasIpv6Address => new(95);

    private static readonly (byte Value, string Name, bool IsText)[] s_known =
    [
        (1, "User-Name", true),
        (2, "User-Password", false),
        (3, "CHAP-Password", false),
        (4, "NAS-IP-Address", false),
        (5, "NAS-Port", false),
        (6, "Service-Type", false),
        (7, "Framed-Protocol", false),
        (8, "Framed-IP-Address", false),
        (9, "Framed-IP-Netmask", false),
        (11, "Filter-Id", true),
        (18, "Reply-Message", true),
        (24, "State", false),
        (25, "Class", false),
        (26, "Vendor-Specific", false),
        (27, "Session-Timeout", false),
        (28, "Idle-Timeout", false),
        (29, "Termination-Action", false),
        (30, "Called-Station-Id", true),
        (31, "Calling-Station-Id", true),
        (32, "NAS-Identifier", true),
        (33, "Proxy-State", false),
        (40, "Acct-Status-Type", false),
        (41, "Acct-Delay-Time", false),
        (42, "Acct-Input-Octets", false),
        (43, "Acct-Output-Octets", false),
        (44, "Acct-Session-Id", true),
        (45, "Acct-Authentic", false),
        (46, "Acct-Session-Time", false),
        (47, "Acct-Input-Packets", false),
        (48, "Acct-Output-Packets", false),
        (49, "Acct-Terminate-Cause", false),
        (50, "Acct-Multi-Session-Id", true),
        (51, "Acct-Link-Count", false),
        (52, "Acct-Input-Gigawords", false),
        (53, "Acct-Output-Gigawords", false),
        (55, "Event-Timestamp", false),
        (60, "CHAP-Challenge", false),
        (61, "NAS-Port-Type", false),
        (69, "Tunnel-Password", false),
        (76, "Prompt", false),
        (77, "Connect-Info", true),
        (79, "EAP-Message", false),
        (80, "Message-Authenticator", false),
        (85, "Acct-Interim-Interval", false),
        (87, "NAS-Port-Id", true),
        (95, "NAS-IPv6-Address", false),
    ];

    /// <summary>As in the RFCs, such as <c>User-Name</c>; null for a kind that this library does not know.</summary>
    public string? Name => Find(this)?.Name;

    /// <summary>Whether the value is text, among the kinds that this library knows.</summary>
    public bool IsText => Find(this)?.IsText ?? false;

    /// <summary>The kind with this name, or this number.</summary>
    public static bool TryParse(string text, out AttributeKind kind)
    {
        foreach (var (value, name, _) in s_known)
        {
            if (name.Equals(text, StringComparison.OrdinalIgnoreCase))
            {
                kind = new AttributeKind(value);
                return true;
            }
        }

        var isNumber = byte.TryParse(text, out var number);
        kind = new AttributeKind(number);
        return isNumber;
    }

    public override string ToString() => Name ?? $"Attribute-{Value}";

    private static (byte Value, string Name, bool IsText)? Find(AttributeKind kind)
    {
        foreach (var known in s_known)
        {
            if (known.Value == kind.Value)
            {
                return known;
            }
        }

        return null;
    }
}

/// <summary>Values of <c>Acct-Status-Type</c>.</summary>
public enum AccountingStatus : uint
{
    Start = 1,
    Stop = 2,
    InterimUpdate = 3,
    AccountingOn = 7,
    AccountingOff = 8,
}
