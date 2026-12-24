namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>
/// The structure that a rule has on the wire, by the first version of the protocol that has it. Each one has the fields of
/// the one before and more.
/// </summary>
public enum FirewallRuleFormat : ushort
{
    /// <summary><c>FW_RULE2_0</c>: Windows Vista and Windows Server 2008.</summary>
    V20 = 0x0200,

    /// <summary><c>FW_RULE2_10</c>: Windows 7 and Windows Server 2008 R2.</summary>
    V210 = 0x020A,

    /// <summary>
    /// <c>FW_RULE2_20</c>: Windows 8, Windows Server 2012 and their R2. Local users and packages.
    /// </summary>
    V220 = 0x0214,

    /// <summary><c>FW_RULE2_24</c>: Windows 10. Network names.</summary>
    V224 = 0x0218,

    /// <summary><c>FW_RULE2_25</c>. More flags.</summary>
    V225 = 0x0219,

    /// <summary><c>FW_RULE2_26</c>: Windows Server 2016. Remote server names.</summary>
    V226 = 0x021A,

    /// <summary>
    /// <c>FW_RULE2_27</c>: Windows 10 1703 to Windows Server 2019. Binary names and compartments.
    /// </summary>
    V227 = 0x021B,

    /// <summary><c>FW_RULE2_31</c>: Windows Server 2022 and Windows 11. Dynamic keyword addresses.</summary>
    V231 = 0x021F,

    /// <summary><c>FW_RULE</c>: Windows Server 2025. Package family names.</summary>
    V233 = 0x0221,
}

/// <summary>Versions of the protocol.</summary>
internal static class FirewallVersion
{
    private static readonly FirewallRuleFormat[] Formats = Enum.GetValues<FirewallRuleFormat>();

    /// <summary>The structure of a version of the protocol; null before the first one.</summary>
    public static FirewallRuleFormat? FormatOf(ushort version)
    {
        var index = Array.FindLastIndex(Formats, f => (ushort)f <= version);
        return index < 0 ? null : Formats[index];
    }

    /// <summary><c>2.31</c>.</summary>
    public static string Text(ushort version) => $"{version >> 8}.{version & 0xFF}";

    public static string Text(FirewallRuleFormat format) => Text((ushort)format);
}
