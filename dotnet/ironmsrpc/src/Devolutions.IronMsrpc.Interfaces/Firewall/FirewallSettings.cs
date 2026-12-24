using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>The settings of the whole computer (<c>FW_GLOBAL_CONFIG</c>).</summary>
public enum FirewallGlobalSetting : ushort
{
    /// <summary>The latest version of the protocol whose rules the server understands. Read only.</summary>
    PolicyVersionSupported = 1,

    /// <summary>The profiles in use. Only in the dynamic store, and read only.</summary>
    CurrentProfile = 2,

    DisableStatefulFtp = 3,
    DisableStatefulPptp = 4,

    /// <summary>In seconds.</summary>
    SecurityAssociationIdleTime = 5,

    PresharedKeyEncoding = 6,
    IpsecExempt = 7,
    CrlCheck = 8,
    IpsecThroughNat = 9,

    /// <summary>The version of the policy in a store.</summary>
    PolicyVersion = 10,

    /// <summary>
    /// The latest version of the protocol whose structures the server has. Read only, since 2.1.
    /// </summary>
    BinaryVersionSupported = 11,

    OpportunisticallyMatchAuthSet = 14,
    EnablePacketQueue = 17,
}

/// <summary>A setting of a profile (<c>FW_PROFILE_CONFIG</c>).</summary>
public enum FirewallProfileSetting : ushort
{
    /// <summary>Whether the firewall is on.</summary>
    EnableFirewall = 1,

    DisableStealthMode = 2,

    /// <summary>Blocks all inbound traffic, whatever the rules allow.</summary>
    Shielded = 3,

    DisableUnicastResponses = 4,
    LogDroppedPackets = 5,
    LogSuccessfulConnections = 6,
    LogIgnoredRules = 7,

    /// <summary>In KB, 1 to 32767.</summary>
    LogMaxFileSize = 8,

    /// <summary>A text.</summary>
    LogFilePath = 9,

    DisableInboundNotifications = 10,
    AllowAuthorizedApplicationsMerge = 11,
    AllowGloballyOpenPortsMerge = 12,

    /// <summary>Whether the rules of the computer count beside those of the group policies.</summary>
    AllowLocalPolicyMerge = 13,

    AllowLocalIpsecPolicyMerge = 14,

    /// <summary>The interfaces without a firewall.</summary>
    DisabledInterfaces = 15,

    /// <summary>Outbound traffic that no rule matches: a <see cref="FirewallDefaultAction"/>.</summary>
    DefaultOutboundAction = 16,

    /// <summary>Inbound traffic that no rule matches: a <see cref="FirewallDefaultAction"/>.</summary>
    DefaultInboundAction = 17,

    DisableStealthModeIpsecExemption = 18,
}

/// <summary>What happens to traffic that no rule matches.</summary>
public enum FirewallDefaultAction : uint
{
    Allow = 0,
    Block = 1,
}

/// <summary>What a setting is set to.</summary>
public abstract record FirewallSettingValue
{
    private FirewallSettingValue()
    {
    }

    /// <summary>
    /// Reads the buffer of a setting; null when it does not have the layout of the setting.
    /// </summary>
    public static FirewallSettingValue? Decode(FirewallProfileSetting setting, ReadOnlySpan<byte> bytes)
    {
        switch (setting)
        {
            case FirewallProfileSetting.LogFilePath:
                return DecodeText(bytes) is { } text ? new Text(text) : null;
            case FirewallProfileSetting.DisabledInterfaces:
                return DecodeInterfaces(bytes) is { } ids ? new Interfaces(ids) : null;
            default:
                return bytes.Length == 4 ? new Number(BinaryPrimitives.ReadUInt32LittleEndian(bytes)) : null;
        }
    }

    /// <summary>The buffer of the setting, as a 64-bit server gives it.</summary>
    public abstract byte[] Encode();

    private static string? DecodeText(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length % 2 != 0)
        {
            return null;
        }

        for (var end = 0; end < bytes.Length; end += 2)
        {
            if (bytes[end] == 0 && bytes[end + 1] == 0)
            {
                try
                {
                    return new UnicodeEncoding(false, false, throwOnInvalidBytes: true).GetString(bytes[..end]);
                }
                catch (DecoderFallbackException)
                {
                    return null;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// <c>FW_INTERFACE_LUIDS</c> as it is in the memory of the server, whose pointers have 4 or 8 bytes: the count, the
    /// pointer, then the GUIDs.
    /// </summary>
    private static Guid[]? DecodeInterfaces(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 8)
        {
            return null;
        }

        var size = BinaryPrimitives.ReadUInt32LittleEndian(bytes) * 16L;
        if (bytes.Length - size is not (8 or 16))
        {
            return null;
        }

        var ids = new Guid[size / 16];
        bytes = bytes[^(int)size..];
        for (var i = 0; i < ids.Length; i++)
        {
            ids[i] = new Guid(bytes.Slice(16 * i, 16));
        }

        return ids;
    }

    public sealed record Number(uint Value) : FirewallSettingValue
    {
        public override byte[] Encode()
        {
            var bytes = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, Value);
            return bytes;
        }

        public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
    }

    public sealed record Text(string Value) : FirewallSettingValue
    {
        public override byte[] Encode() => Encoding.Unicode.GetBytes(Value + '\0');

        public override string ToString() => Value;
    }

    /// <summary>The GUIDs of interfaces.</summary>
    public sealed record Interfaces(Guid[] Ids) : FirewallSettingValue
    {
        public override byte[] Encode()
        {
            var bytes = new byte[16 + (16 * Ids.Length)];
            BinaryPrimitives.WriteInt32LittleEndian(bytes, Ids.Length);
            bytes[8] = Ids.Length > 0 ? (byte)1 : (byte)0;
            for (var i = 0; i < Ids.Length; i++)
            {
                Ids[i].TryWriteBytes(bytes.AsSpan(16 + (16 * i)));
            }

            return bytes;
        }

        public override string ToString() => string.Join(", ", Ids);
    }
}

/// <summary>The settings that a store has for a profile. Null is what it does not set.</summary>
public sealed class FirewallProfileSettings
{
    /// <summary>Whether the firewall is on.</summary>
    public bool? IsEnabled { get; private set; }

    public FirewallDefaultAction? DefaultInbound { get; private set; }

    public FirewallDefaultAction? DefaultOutbound { get; private set; }

    /// <summary>All inbound traffic is blocked, whatever the rules allow.</summary>
    public bool? IsShielded { get; private set; }

    public bool? IsStealthModeDisabled { get; private set; }

    public bool? IsStealthModeIpsecExemptionDisabled { get; private set; }

    public bool? AreUnicastResponsesDisabled { get; private set; }

    public bool? AreInboundNotificationsDisabled { get; private set; }

    public bool? LogsDroppedPackets { get; private set; }

    public bool? LogsSuccessfulConnections { get; private set; }

    public bool? LogsIgnoredRules { get; private set; }

    /// <summary>In KB.</summary>
    public uint? LogMaxFileSize { get; private set; }

    public string? LogFilePath { get; private set; }

    public bool? AllowsAuthorizedApplicationsMerge { get; private set; }

    public bool? AllowsGloballyOpenPortsMerge { get; private set; }

    /// <summary>Whether the rules of the computer count beside those of the group policies.</summary>
    public bool? AllowsLocalPolicyMerge { get; private set; }

    public bool? AllowsLocalIpsecPolicyMerge { get; private set; }

    /// <summary>The interfaces without a firewall.</summary>
    public IReadOnlyList<Guid>? DisabledInterfaces { get; private set; }

    /// <summary>Takes in the value of one setting.</summary>
    internal void Set(FirewallProfileSetting setting, FirewallSettingValue value)
    {
        var number = (value as FirewallSettingValue.Number)?.Value;
        bool? flag = number is null ? null : number != 0;
        switch (setting)
        {
            case FirewallProfileSetting.EnableFirewall:
                IsEnabled = flag;
                break;
            case FirewallProfileSetting.DisableStealthMode:
                IsStealthModeDisabled = flag;
                break;
            case FirewallProfileSetting.Shielded:
                IsShielded = flag;
                break;
            case FirewallProfileSetting.DisableUnicastResponses:
                AreUnicastResponsesDisabled = flag;
                break;
            case FirewallProfileSetting.LogDroppedPackets:
                LogsDroppedPackets = flag;
                break;
            case FirewallProfileSetting.LogSuccessfulConnections:
                LogsSuccessfulConnections = flag;
                break;
            case FirewallProfileSetting.LogIgnoredRules:
                LogsIgnoredRules = flag;
                break;
            case FirewallProfileSetting.LogMaxFileSize:
                LogMaxFileSize = number;
                break;
            case FirewallProfileSetting.LogFilePath:
                LogFilePath = (value as FirewallSettingValue.Text)?.Value;
                break;
            case FirewallProfileSetting.DisableInboundNotifications:
                AreInboundNotificationsDisabled = flag;
                break;
            case FirewallProfileSetting.AllowAuthorizedApplicationsMerge:
                AllowsAuthorizedApplicationsMerge = flag;
                break;
            case FirewallProfileSetting.AllowGloballyOpenPortsMerge:
                AllowsGloballyOpenPortsMerge = flag;
                break;
            case FirewallProfileSetting.AllowLocalPolicyMerge:
                AllowsLocalPolicyMerge = flag;
                break;
            case FirewallProfileSetting.AllowLocalIpsecPolicyMerge:
                AllowsLocalIpsecPolicyMerge = flag;
                break;
            case FirewallProfileSetting.DisabledInterfaces:
                DisabledInterfaces = (value as FirewallSettingValue.Interfaces)?.Ids;
                break;
            case FirewallProfileSetting.DefaultOutboundAction:
                DefaultOutbound = (FirewallDefaultAction?)number;
                break;
            case FirewallProfileSetting.DefaultInboundAction:
                DefaultInbound = (FirewallDefaultAction?)number;
                break;
            case FirewallProfileSetting.DisableStealthModeIpsecExemption:
                IsStealthModeIpsecExemptionDisabled = flag;
                break;
        }
    }
}
