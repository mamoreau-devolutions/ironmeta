using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Netlogon;

/// <summary>What both sides of a secure channel can do (MS-NRPC 3.1.4.2).</summary>
[Flags]
internal enum NegotiateFlags : uint
{
    None = 0,

    /// <summary>G: validation information of any level.</summary>
    AnyValidation = 0x0000_0040,

    /// <summary>L: several calls at once.</summary>
    ConcurrentCalls = 0x0000_0800,

    /// <summary>P: transitive trusts.</summary>
    TransitiveTrusts = 0x0000_8000,

    /// <summary>T: trusts between forests.</summary>
    ForestTrusts = 0x0008_0000,

    /// <summary>U: the server ignores its emulation of Windows NT 4.</summary>
    NoNt4Emulation = 0x0010_0000,

    /// <summary>W: AES and SHA-2.</summary>
    Aes = 0x0100_0000,

    /// <summary>Y: secure RPC.</summary>
    SecureRpc = 0x4000_0000,

    /// <summary>Without these there is no secure channel.</summary>
    Required = AnyValidation | Aes | SecureRpc,

    /// <summary>What the client offers: neither RC4 (C) nor the session key of MD5 (O).</summary>
    Offered = Required | ConcurrentCalls | TransitiveTrusts | ForestTrusts | NoNt4Emulation,
}

/// <summary>Whose account opens a secure channel (<c>NETLOGON_SECURE_CHANNEL_TYPE</c>).</summary>
public enum SecureChannelType
{
    /// <summary>A member of the domain.</summary>
    Workstation = 2,

    /// <summary>A domain controller.</summary>
    Server = 6,
}

/// <summary>How a domain controller checks a login (MS-NRPC 2.2.1.4.15, <c>ParameterControl</c>).</summary>
[Flags]
public enum NetworkLogonOptions : uint
{
    None = 0,

    /// <summary>A wrong user does not become the guest.</summary>
    NoGuest = 0x0010,

    /// <summary>The accounts of domain controllers may log in too.</summary>
    AllowDomainControllers = 0x0020,

    /// <summary>The accounts of computers may log in too.</summary>
    AllowComputers = 0x0800,
}

/// <summary>
/// An NTLM login to check: what the server of it got from its client (MS-NLMP 2.2.1.3), and the challenge that it had sent.
/// </summary>
public sealed class NetworkLogon
{
    /// <summary>The domain as the client wrote it.</summary>
    public string Domain { get; init; } = "";

    public required string User { get; init; }

    public string Workstation { get; init; } = "";

    /// <summary><c>ServerChallenge</c>: 8 bytes.</summary>
    public required byte[] Challenge { get; init; }

    public required byte[] NtResponse { get; init; }

    public byte[] LmResponse { get; init; } = [];

    public NetworkLogonOptions Options { get; init; }
}

/// <summary>Who a <see cref="NetworkLogon"/> is.</summary>
public sealed class NetworkLogonResult
{
    /// <summary>
    /// The user, and the groups of the domain. Those of a computer that have the user or one of these groups as a member
    /// come from <see cref="SamClient.GetLocalGroupsAsync"/>.
    /// </summary>
    public required AccountGroups Account { get; init; }

    /// <summary>Everyone may become the guest.</summary>
    public bool IsGuest { get; init; }

    /// <summary>
    /// <c>SessionBaseKey</c> (MS-NLMP 3.3.2), from which the keys that sign and seal come: a secret.
    /// </summary>
    public required byte[] SessionKey { get; init; }
}

/// <summary><c>NETLOGON_AUTHENTICATOR</c>.</summary>
internal sealed class NetlogonAuthenticator
{
    public static readonly NdrType<NetlogonAuthenticator> Ndr = Struct<NetlogonAuthenticator>()
        .Field(FixedBytes(NetlogonCryptography.CredentialSize), a => a.Credential, (a, v) => a.Credential = v)
        .Field(U32, a => a.Timestamp, (a, v) => a.Timestamp = v);

    public byte[] Credential { get; set; } = new byte[NetlogonCryptography.CredentialSize];

    /// <summary>Seconds since 1970.</summary>
    public uint Timestamp { get; set; }
}

/// <summary><c>NETLOGON_CAPABILITIES</c>.</summary>
internal abstract record NetlogonCapabilities
{
    public static readonly NdrUnion<NetlogonCapabilities> Ndr = Union<NetlogonCapabilities>(NdrDiscriminant.UInt32)
        .Arm<Negotiated, uint>(1, U32, c => (uint)c.Flags, v => new((NegotiateFlags)v))
        .Arm<Requested, uint>(2, U32, c => (uint)c.Flags, v => new((NegotiateFlags)v));

    public sealed record Negotiated(NegotiateFlags Flags) : NetlogonCapabilities;

    /// <summary>What the client asked for, as the server saw it.</summary>
    public sealed record Requested(NegotiateFlags Flags) : NetlogonCapabilities;
}

/// <summary><c>STRING</c>: bytes with their length.</summary>
internal sealed class CountedBytes
{
    public static readonly NdrType<CountedBytes> Ndr = Struct<CountedBytes>()
        .Field(U16, s => s._length, (s, v) => s._length = v)
        .Field(U16, s => s._maximumLength, (s, v) => s._maximumLength = v)
        .Field(Unique(ConformantVarying(U8)), s => s._buffer, (s, v) => s._buffer = v);

    private ushort _length;
    private ushort _maximumLength;
    private ConformantVaryingArray<byte>? _buffer;

    public static CountedBytes Of(byte[] bytes)
    {
        var length = checked((ushort)bytes.Length);
        return new() { _length = length, _maximumLength = length, _buffer = new(bytes) };
    }

    /// <summary>Null when the lengths do not fit together.</summary>
    public byte[]? Bytes => (_buffer?.Items ?? []) is var bytes && bytes.Length == _length ? bytes : null;
}

/// <summary><c>NETLOGON_NETWORK_INFO</c>, with the <c>NETLOGON_LOGON_IDENTITY_INFO</c> that it starts with.</summary>
internal sealed class NetworkLogonInfo
{
    private static readonly NdrType<NetworkLogonInfo> Identity = Struct<NetworkLogonInfo>()
        .Field(UnicodeString, i => i.Domain, (i, v) => i.Domain = v)
        .Field(U32, i => (uint)i.Options, (i, v) => i.Options = (NetworkLogonOptions)v)
        .Field(Fixed(U32, 2), _ => new uint[2], (_, _) => { })
        .Field(UnicodeString, i => i.User, (i, v) => i.User = v)
        .Field(UnicodeString, i => i.Workstation, (i, v) => i.Workstation = v);

    public static readonly NdrType<NetworkLogonInfo> Ndr = Struct<NetworkLogonInfo>()
        .Field(
            Identity,
            i => i,
            (i, v) => (i.Domain, i.Options, i.User, i.Workstation) = (v.Domain, v.Options, v.User, v.Workstation))
        .Field(FixedBytes(8), i => i.Challenge, (i, v) => i.Challenge = v)
        .Field(CountedBytes.Ndr, i => i.NtResponse, (i, v) => i.NtResponse = v)
        .Field(CountedBytes.Ndr, i => i.LmResponse, (i, v) => i.LmResponse = v);

    public string? Domain { get; set; }

    public NetworkLogonOptions Options { get; set; }

    public string? User { get; set; }

    public string? Workstation { get; set; }

    public byte[] Challenge { get; set; } = new byte[8];

    public CountedBytes NtResponse { get; set; } = new();

    public CountedBytes LmResponse { get; set; } = new();
}

/// <summary><c>NETLOGON_LEVEL</c>: only network logons.</summary>
internal abstract record LogonLevel
{
    public static readonly NdrUnion<LogonLevel> Ndr = Union<LogonLevel>(NdrDiscriminant.Enum)
        .Arm<Network, NetworkLogonInfo?>(2, Unique(NetworkLogonInfo.Ndr), l => l.Info, v => new(v))
        .Arm<NetworkTransitive, NetworkLogonInfo?>(6, Unique(NetworkLogonInfo.Ndr), l => l.Info, v => new(v));

    private LogonLevel(NetworkLogonInfo? info) => Info = info;

    public NetworkLogonInfo? Info { get; }

    public sealed record Network(NetworkLogonInfo? Info) : LogonLevel(Info);

    /// <summary>One that may go on to the domains that others trust.</summary>
    public sealed record NetworkTransitive(NetworkLogonInfo? Info) : LogonLevel(Info);
}

/// <summary><c>NETLOGON_SID_AND_ATTRIBUTES</c>.</summary>
internal sealed class SidAndAttributes
{
    public static readonly NdrType<SidAndAttributes> Ndr = Struct<SidAndAttributes>()
        .Field(Unique(RpcSid.Ndr), s => s.Sid, (s, v) => s.Sid = v)
        .Field(U32, s => (uint)s.Attributes, (s, v) => s.Attributes = (GroupAttributes)v);

    public RpcSid? Sid { get; set; }

    public GroupAttributes Attributes { get; set; }
}

/// <summary>
/// <c>NETLOGON_VALIDATION_SAM_INFO4</c>: what is of use here, the rest is skipped. The session key of the user is as it is:
/// only the older levels encrypt it by itself.
/// </summary>
internal sealed class LogonValidation
{
    /// <summary><c>NetlogonValidationSamInfo4</c>.</summary>
    public const ushort Level = 6;

    private const uint Guest = 1;
    private const int OtherOrganization = 1000;

    /// <summary>
    /// Skipped, in this order: 6 times (an <c>OLD_LARGE_INTEGER</c> is aligned to 4 bytes); the full name, the logon script,
    /// the profile, the home directory and its drive; two counts of 16 bits; the server; the LM key; the kind of account, a
    /// status, 2 times, the failures and a reserved number; the DNS name of the domain, the UPN, and 10 more strings.
    /// </summary>
    public static readonly NdrType<LogonValidation> Ndr = Struct<LogonValidation>()
        .Field(Fixed(U32, 12), _ => new uint[12], (_, _) => { })
        .Field(UnicodeString, i => i.EffectiveName, (i, v) => i.EffectiveName = v)
        .Field(Fixed(UnicodeString, 5), _ => new string?[5], (_, _) => { })
        .Field(Fixed(U16, 2), _ => new ushort[2], (_, _) => { })
        .Field(U32, i => i.UserId, (i, v) => i.UserId = v)
        .Field(U32, i => i.PrimaryGroupId, (i, v) => i.PrimaryGroupId = v)
        .Field(U32, i => i.GroupCount, (i, v) => i.GroupCount = v)
        .Field(Unique(Conformant(GroupMembership.Ndr)), i => i.Groups, (i, v) => i.Groups = v)
        .Field(U32, i => i.UserFlags, (i, v) => i.UserFlags = v)
        .Field(FixedBytes(16), i => i.SessionKey, (i, v) => i.SessionKey = v)
        .Field(UnicodeString, _ => null, (_, _) => { })
        .Field(UnicodeString, i => i.DomainName, (i, v) => i.DomainName = v)
        .Field(Unique(RpcSid.Ndr), i => i.DomainSid, (i, v) => i.DomainSid = v)
        .Field(FixedBytes(8), _ => new byte[8], (_, _) => { })
        .Field(Fixed(U32, 8), _ => new uint[8], (_, _) => { })
        .Field(U32, i => i.SidCount, (i, v) => i.SidCount = v)
        .Field(Unique(Conformant(SidAndAttributes.Ndr)), i => i.ExtraSids, (i, v) => i.ExtraSids = v)
        .Field(Fixed(UnicodeString, 12), _ => new string?[12], (_, _) => { });

    public string? EffectiveName { get; set; }

    /// <summary>0 when the first of the other SIDs is the user.</summary>
    public uint UserId { get; set; }

    public uint PrimaryGroupId { get; set; }

    public uint GroupCount { get; set; }

    public GroupMembership[]? Groups { get; set; }

    public uint UserFlags { get; set; }

    public byte[] SessionKey { get; set; } = new byte[16];

    public string? DomainName { get; set; }

    public RpcSid? DomainSid { get; set; }

    public uint SidCount { get; set; }

    public SidAndAttributes[]? ExtraSids { get; set; }

    /// <summary>The user and the groups, with what every login has, as <see cref="SamClient"/> gives them.</summary>
    /// <exception cref="IronMeta.Core.WireFormatException">Something is missing.</exception>
    public NetworkLogonResult ToResult()
    {
        var groups = Groups ?? [];
        var extra = ExtraSids ?? [];
        if (GroupCount != groups.Length || SidCount != extra.Length)
        {
            throw new IronMeta.Core.WireFormatException("another number of groups than it says");
        }

        var domain = DomainSid ?? throw Missing("domain");
        RpcSid sid;
        if (UserId == 0)
        {
            sid = extra is [{ Sid: { } user }, ..] ? user : throw Missing("user");
            extra = extra[1..];
        }
        else
        {
            sid = domain.WithRid(UserId);
        }

        // Groups that only deny are not enabled.
        List<RpcSid> sids =
        [
            .. groups.Where(g => g.Attributes.HasFlag(GroupAttributes.Enabled)).Select(g => domain.WithRid(g.Rid)),
            .. extra.Where(g => g.Attributes.HasFlag(GroupAttributes.Enabled)).Select(g => g.Sid).OfType<RpcSid>(),
            new RpcSid(1, 0),
        ];
        var isGuest = (UserFlags & Guest) != 0;
        if (!isGuest)
        {
            sids.Add(new RpcSid(5, 11));
            if (!sids.Contains(new RpcSid(5, OtherOrganization)))
            {
                sids.Add(new RpcSid(5, 15));
            }
        }

        return new()
        {
            Account = new AccountGroups(
                sid, EffectiveName ?? throw Missing("name"), DomainName ?? throw Missing("domain"), [.. sids.Distinct()]),
            IsGuest = isGuest,
            SessionKey = SessionKey,
        };
    }

    private static IronMeta.Core.WireFormatException Missing(string what) => new($"a login without its {what}");
}

/// <summary><c>NETLOGON_VALIDATION</c>.</summary>
internal abstract record LogonValidationBuffer
{
    public static readonly NdrUnion<LogonValidationBuffer> Ndr = Union<LogonValidationBuffer>(NdrDiscriminant.Enum)
        .Arm<Sam4, LogonValidation?>(LogonValidation.Level, Unique(LogonValidation.Ndr), b => b.Value, v => new(v));

    public sealed record Sam4(LogonValidation? Value) : LogonValidationBuffer;
}
