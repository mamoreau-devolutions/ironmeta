using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Shares;

/// <summary>What a share is (MS-SRVS 2.2.2.4): a kind, in the bits of <see cref="KindMask"/>, and flags.</summary>
[Flags]
public enum ShareType : uint
{
    /// <summary>A directory.</summary>
    Disk = 0,
    PrintQueue = 1,
    Device = 2,
    Ipc = 3,
    KindMask = 0xFF,
    Cluster = 0x0200_0000,
    ScaleOutCluster = 0x0400_0000,
    ClusterDfs = 0x0800_0000,

    /// <summary>The share is lost when the server restarts.</summary>
    Temporary = 0x4000_0000,

    /// <summary>An administrative share: <c>IPC$</c>, <c>ADMIN$</c>, <c>C$</c>, ...</summary>
    Special = 0x8000_0000,
}

/// <summary>What a file was opened for (MS-SRVS 2.2.4.7).</summary>
[Flags]
public enum OpenFileAccess : uint
{
    None = 0,
    Read = 0x01,
    Write = 0x02,
    Create = 0x04,
}

/// <summary>The Win32 and <c>NERR</c> errors that the operations return most.</summary>
public static class ServerStatus
{
    public const uint Success = 0;
    public const uint AccessDenied = 5;
    public const uint InvalidParameter = 87;

    /// <summary>The name of the share is malformed.</summary>
    public const uint InvalidName = 123;
    public const uint InvalidLevel = 124;
    public const uint MoreData = 234;

    /// <summary><c>NERR_UnknownDevDir</c>: the directory to share does not exist.</summary>
    public const uint DirectoryNotFound = 2116;

    /// <summary><c>NERR_DuplicateShare</c>.</summary>
    public const uint DuplicateShare = 2118;

    /// <summary><c>NERR_UserNotFound</c>.</summary>
    public const uint UserNotFound = 2221;

    /// <summary><c>NERR_NetNameNotFound</c>: there is no such share.</summary>
    public const uint ShareNotFound = 2310;

    /// <summary><c>NERR_ClientNameNotFound</c>: there is no such session.</summary>
    public const uint SessionNotFound = 2312;

    /// <summary><c>NERR_FileIdNotFound</c>.</summary>
    public const uint FileNotFound = 2314;

    /// <summary><c>NERR_InvalidComputer</c>: the name of the client does not start with <c>\\</c>.</summary>
    public const uint InvalidComputer = 2351;
}

/// <summary>A share, from <c>SHARE_INFO_1</c>, <c>SHARE_INFO_2</c> or <c>SHARE_INFO_502_I</c>.</summary>
public sealed record ShareInformation
{
    /// <summary><c>shi2_max_uses</c> without a limit.</summary>
    public const uint Unlimited = uint.MaxValue;

    internal static readonly NdrType<ShareInformation> Level1 = Struct<ShareInformation>()
        .Field(Unique(WideString), s => s.Name, (s, v) => s.Name = v ?? "")
        .Field(U32, s => (uint)s.Type, (s, v) => s.Type = (ShareType)v)
        .Field(Unique(WideString), s => s.Remark, (s, v) => s.Remark = v);

    /// <summary>The permissions and the password, of servers with a password for each share, are not kept.</summary>
    internal static readonly NdrType<ShareInformation> Level2 = Struct<ShareInformation>()
        .Field(Unique(WideString), s => s.Name, (s, v) => s.Name = v ?? "")
        .Field(U32, s => (uint)s.Type, (s, v) => s.Type = (ShareType)v)
        .Field(Unique(WideString), s => s.Remark, (s, v) => s.Remark = v)
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(U32, s => s.MaxUses ?? Unlimited, (s, v) => s.MaxUses = v)
        .Field(U32, s => s.CurrentUses ?? 0, (s, v) => s.CurrentUses = v)
        .Field(Unique(WideString), s => s.Path, (s, v) => s.Path = v)
        .Field(Unique(WideString), _ => null, (_, _) => { });

    /// <summary><c>SHARE_INFO_502_I</c>: level 2 and the security descriptor.</summary>
    internal static readonly NdrType<ShareInformation> Level502 = Struct<ShareInformation>()
        .Field(Unique(WideString), s => s.Name, (s, v) => s.Name = v ?? "")
        .Field(U32, s => (uint)s.Type, (s, v) => s.Type = (ShareType)v)
        .Field(Unique(WideString), s => s.Remark, (s, v) => s.Remark = v)
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(U32, s => s.MaxUses ?? Unlimited, (s, v) => s.MaxUses = v)
        .Field(U32, s => s.CurrentUses ?? 0, (s, v) => s.CurrentUses = v)
        .Field(Unique(WideString), s => s.Path, (s, v) => s.Path = v)
        .Field(Unique(WideString), _ => null, (_, _) => { })
        .Field(U32, s => (uint)(s.SecurityDescriptor?.Length ?? 0), (_, _) => { })
        .Field(Unique(ConformantBytes), s => s.SecurityDescriptor, (s, v) => s.SecurityDescriptor = v);

    /// <summary><c>SHARE_INFO_1004</c>.</summary>
    internal static readonly NdrType<ShareInformation> Level1004 = Struct<ShareInformation>()
        .Field(Unique(WideString), s => s.Remark, (s, v) => s.Remark = v);

    /// <summary><c>SHARE_INFO_1006</c>.</summary>
    internal static readonly NdrType<ShareInformation> Level1006 = Struct<ShareInformation>()
        .Field(U32, s => s.MaxUses ?? Unlimited, (s, v) => s.MaxUses = v);

    /// <summary><c>SHARE_INFO_1501_I</c>.</summary>
    internal static readonly NdrType<ShareInformation> Level1501 = Struct<ShareInformation>()
        .Field(U32, s => (uint)(s.SecurityDescriptor?.Length ?? 0), (_, _) => { })
        .Field(Unique(ConformantBytes), s => s.SecurityDescriptor, (s, v) => s.SecurityDescriptor = v);

    public string Name { get; set; } = "";

    public ShareType Type { get; set; }

    public string? Remark { get; set; }

    /// <summary>The directory on the server. Level 2 only, as what follows.</summary>
    public string? Path { get; set; }

    public uint? CurrentUses { get; set; }

    /// <summary><see cref="Unlimited"/>, or how many users can use the share at once.</summary>
    public uint? MaxUses { get; set; }

    /// <summary>
    /// Who may use the share: a self-relative security descriptor (MS-DTYP 2.4.6). Level 502 only; null if the server
    /// returns none, as for an administrative share.
    /// </summary>
    public byte[]? SecurityDescriptor { get; set; }

    /// <summary>Whether it shares a directory, as <c>C$</c> does too.</summary>
    public bool IsDisk => (Type & ShareType.KindMask) == ShareType.Disk;

    /// <summary>Whether it is an administrative share, such as <c>C$</c>.</summary>
    public bool IsSpecial => Type.HasFlag(ShareType.Special);
}

/// <summary>An SMB session on the server, from <c>SESSION_INFO_10</c> or <c>SESSION_INFO_502</c>.</summary>
public sealed record SessionInformation
{
    internal static readonly NdrType<SessionInformation> Level10 = Struct<SessionInformation>()
        .Field(Unique(WideString), s => s.Client, (s, v) => s.Client = v ?? "")
        .Field(Unique(WideString), s => s.User, (s, v) => s.User = v ?? "")
        .Field(U32, s => s.Seconds, (s, v) => s.Seconds = v)
        .Field(U32, s => s.IdleSeconds, (s, v) => s.IdleSeconds = v);

    internal static readonly NdrType<SessionInformation> Level502 = Struct<SessionInformation>()
        .Field(Unique(WideString), s => s.Client, (s, v) => s.Client = v ?? "")
        .Field(Unique(WideString), s => s.User, (s, v) => s.User = v ?? "")
        .Field(U32, s => s.OpenFiles ?? 0, (s, v) => s.OpenFiles = v)
        .Field(U32, s => s.Seconds, (s, v) => s.Seconds = v)
        .Field(U32, s => s.IdleSeconds, (s, v) => s.IdleSeconds = v)
        .Field(U32, s => s.UserFlags ?? 0, (s, v) => s.UserFlags = v)
        .Field(Unique(WideString), s => s.ClientType, (s, v) => s.ClientType = v)
        .Field(Unique(WideString), s => s.Transport, (s, v) => s.Transport = v);

    /// <summary>
    /// The computer name or the address of the client. Windows gives the address of an SMB2 client bare, as
    /// <c>10.0.0.5</c>.
    /// </summary>
    public string Client { get; set; } = "";

    /// <summary>Without its domain.</summary>
    public string User { get; set; } = "";

    /// <summary>How long ago the session started.</summary>
    public uint Seconds { get; set; }

    /// <summary>How long ago it was last used.</summary>
    public uint IdleSeconds { get; set; }

    /// <summary>How many files it has open. Level 502 only, as what follows.</summary>
    public uint? OpenFiles { get; set; }

    /// <summary>1 for a guest, 2 for a user without password encryption (MS-SRVS 2.2.2.3).</summary>
    public uint? UserFlags { get; set; }

    /// <summary>Empty for an SMB2 session, as the transport.</summary>
    public string? ClientType { get; set; }

    public string? Transport { get; set; }
}

/// <summary>A connection of a client to a share, from <c>CONNECTION_INFO_1</c>.</summary>
public sealed record ShareConnection
{
    internal static readonly NdrType<ShareConnection> Level1 = Struct<ShareConnection>()
        .Field(U32, c => c.Id, (c, v) => c.Id = v)
        .Field(U32, c => (uint)c.Type, (c, v) => c.Type = (ShareType)v)
        .Field(U32, c => c.OpenFiles, (c, v) => c.OpenFiles = v)
        .Field(U32, c => c.Users, (c, v) => c.Users = v)
        .Field(U32, c => c.Seconds, (c, v) => c.Seconds = v)
        .Field(Unique(WideString), c => c.User, (c, v) => c.User = v)
        .Field(Unique(WideString), c => c.Name, (c, v) => c.Name = v);

    public uint Id { get; set; }

    public ShareType Type { get; set; }

    public uint OpenFiles { get; set; }

    public uint Users { get; set; }

    /// <summary>How long ago it was made.</summary>
    public uint Seconds { get; set; }

    public string? User { get; set; }

    /// <summary>The client, when the connections of a share were asked for; the share, for those of a client.</summary>
    public string? Name { get; set; }
}

/// <summary>An open file, device or named pipe, from <c>FILE_INFO_3</c>.</summary>
public sealed record OpenFile
{
    internal static readonly NdrType<OpenFile> Level3 = Struct<OpenFile>()
        .Field(U32, f => f.Id, (f, v) => f.Id = v)
        .Field(U32, f => (uint)f.Access, (f, v) => f.Access = (OpenFileAccess)v)
        .Field(U32, f => f.Locks, (f, v) => f.Locks = v)
        .Field(Unique(WideString), f => f.Path, (f, v) => f.Path = v)
        .Field(Unique(WideString), f => f.User, (f, v) => f.User = v);

    /// <summary>For <see cref="ServerServiceClient.CloseFileAsync"/>.</summary>
    public uint Id { get; set; }

    public OpenFileAccess Access { get; set; }

    public uint Locks { get; set; }

    /// <summary>The path on the server, or <c>\name</c> for a pipe opened over SMB2.</summary>
    public string? Path { get; set; }

    public string? User { get; set; }
}

/// <summary><c>SERVER_INFO_101</c>.</summary>
public sealed record ServerInformation
{
    internal static readonly NdrType<ServerInformation> Level101 = Struct<ServerInformation>()
        .Field(U32, s => s.PlatformId, (s, v) => s.PlatformId = v)
        .Field(Unique(WideString), s => s.Name, (s, v) => s.Name = v)
        .Field(U32, s => s.MajorVersion, (s, v) => s.MajorVersion = v)
        .Field(U32, s => s.MinorVersion, (s, v) => s.MinorVersion = v)
        .Field(U32, s => s.ServerType, (s, v) => s.ServerType = v)
        .Field(Unique(WideString), s => s.Comment, (s, v) => s.Comment = v);

    /// <summary>500 for Windows NT and what came after.</summary>
    public uint PlatformId { get; set; }

    public string? Name { get; set; }

    public uint MajorVersion { get; set; }

    public uint MinorVersion { get; set; }

    /// <summary>What it runs, as <c>SV_TYPE_*</c> bits (MS-SRVS 2.2.2.7).</summary>
    public uint ServerType { get; set; }

    public string? Comment { get; set; }
}

/// <summary><c>TIME_OF_DAY_INFO</c>: the clock of the server. The parts of the date are in UTC.</summary>
public sealed record ServerTime
{
    internal static readonly NdrType<ServerTime> Ndr = Struct<ServerTime>()
        .Field(U32, t => t.Elapsed, (t, v) => t.Elapsed = v)
        .Field(U32, t => t.Milliseconds, (t, v) => t.Milliseconds = v)
        .Field(U32, t => t.Hours, (t, v) => t.Hours = v)
        .Field(U32, t => t.Minutes, (t, v) => t.Minutes = v)
        .Field(U32, t => t.Seconds, (t, v) => t.Seconds = v)
        .Field(U32, t => t.Hundredths, (t, v) => t.Hundredths = v)
        .Field(I32, t => t.TimeZone, (t, v) => t.TimeZone = v)
        .Field(U32, t => t.TickInterval, (t, v) => t.TickInterval = v)
        .Field(U32, t => t.Day, (t, v) => t.Day = v)
        .Field(U32, t => t.Month, (t, v) => t.Month = v)
        .Field(U32, t => t.Year, (t, v) => t.Year = v)
        .Field(U32, t => t.DayOfWeek, (t, v) => t.DayOfWeek = v);

    /// <summary>Seconds since 1970-01-01 UTC.</summary>
    public uint Elapsed { get; set; }

    /// <summary>Since an arbitrary moment, usually the start of the server.</summary>
    public uint Milliseconds { get; set; }

    public uint Hours { get; set; }

    public uint Minutes { get; set; }

    public uint Seconds { get; set; }

    public uint Hundredths { get; set; }

    /// <summary>Minutes west of UTC, or -1 when unknown.</summary>
    public int TimeZone { get; set; }

    /// <summary>The resolution of the clock, in units of 0.1 ms.</summary>
    public uint TickInterval { get; set; }

    public uint Day { get; set; }

    public uint Month { get; set; }

    public uint Year { get; set; }

    /// <summary>0 for Sunday.</summary>
    public uint DayOfWeek { get; set; }

    /// <summary>The time in UTC, to the second.</summary>
    public DateTime UtcTime => DateTime.UnixEpoch.AddSeconds(Elapsed);
}

/// <summary>
/// The unions of the interface, selected by a level: every arm is a pointer to a structure. <see cref="Value"/> is null
/// for a null pointer, as servers return with an error.
/// </summary>
public sealed class LeveledInfo<T>
    where T : class
{
    public uint Level { get; set; }

    public T? Value { get; set; }
}

/// <summary>A page of an enumeration, <c>*_CONTAINER</c>: the entries, or null to ask for them.</summary>
public sealed class EntryContainer<T>
{
    public T[]? Entries { get; set; }
}

/// <summary>Describes <see cref="LeveledInfo{T}"/>, with the type of each level.</summary>
internal sealed class LeveledInfoType<T>(params (uint Level, NdrType<T> Type)[] arms) : NdrType<LeveledInfo<T>>
    where T : class
{
    public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

    public override void EncodeInline(NdrEncoder encoder, LeveledInfo<T> value)
    {
        if (Find(value.Level) is null)
        {
            throw new ArgumentException($"level {value.Level} is not supported", nameof(value));
        }

        encoder.AlignNdr64(Alignment(encoder.Syntax));
        encoder.WriteUInt32(value.Level);
        encoder.AlignNdr64(Alignment(encoder.Syntax));
        encoder.WritePointer(value.Value is not null);
    }

    public override void EncodeDeferred(NdrEncoder encoder, LeveledInfo<T> value)
    {
        if (value.Value is not null)
        {
            encoder.WriteValue(Find(value.Level)!, value.Value);
        }
    }

    public override LeveledInfo<T> DecodeInline(NdrDecoder decoder)
    {
        decoder.AlignNdr64(Alignment(decoder.Syntax));
        var level = decoder.ReadUInt32();
        if (Find(level) is null)
        {
            throw new WireFormatException($"{typeof(T).Name}: unknown level {level}");
        }

        decoder.AlignNdr64(Alignment(decoder.Syntax));
        decoder.Defer(decoder.ReadPointer());
        return new LeveledInfo<T> { Level = level };
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref LeveledInfo<T> value) =>
        value.Value = decoder.TakeDeferred() == 0 ? null : decoder.ReadValue(Find(value.Level)!);

    private NdrType<T>? Find(uint level) => Array.Find(arms, a => a.Level == level).Type;
}

internal static class ServerNdr
{
    /// <summary>
    /// The <c>*_ENUM_STRUCT</c> structures: a level, then the union of the containers that it selects.
    /// </summary>
    public static NdrType<LeveledInfo<EntryContainer<T>>> Enumeration<T>(
        params (uint Level, NdrType<T> Entry)[] levels) => Struct<LeveledInfo<EntryContainer<T>>>()
        .Field(U32, i => i.Level, (i, v) => i.Level = v)
        .Field(
            new LeveledInfoType<EntryContainer<T>>([.. levels.Select(l => (l.Level, Container(l.Entry)))]),
            i => i,
            SetValue);

    private static NdrType<EntryContainer<T>> Container<T>(NdrType<T> entry) => Struct<EntryContainer<T>>()
        .Field(U32, c => (uint)(c.Entries?.Length ?? 0), (_, _) => { })
        .Field(Unique(Conformant(entry)), c => c.Entries, (c, v) => c.Entries = v);

    private static void SetValue<T>(LeveledInfo<T> info, LeveledInfo<T> union)
        where T : class
    {
        if (union.Level != info.Level)
        {
            throw new WireFormatException($"level {info.Level} with the union of level {union.Level}");
        }

        info.Value = union.Value;
    }
}
