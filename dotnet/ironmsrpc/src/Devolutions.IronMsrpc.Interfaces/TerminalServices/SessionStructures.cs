using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

// The C structures of MS-TSTS 2.2.2 and 6.5 that travel as bytes. A reader takes a buffer that is longer than the
// structure, as a later version of Windows may send, and not one that is shorter.

/// <summary>The bits in front of <c>WINSTATIONCLIENT</c>.</summary>
[Flags]
public enum SessionClientOptions : uint
{
    None = 0,
    TextOnly = 1 << 0,
    DisableCtrlAltDel = 1 << 1,
    Mouse = 1 << 2,
    DoubleClickDetect = 1 << 3,
    INetClient = 1 << 4,
    PromptForPassword = 1 << 5,
    MaximizeShell = 1 << 6,
    EnableWindowsKey = 1 << 7,
    RemoteConsoleAudio = 1 << 8,
    PasswordIsSmartCardPin = 1 << 9,
    NoAudioPlayback = 1 << 10,
    UsingSavedCredentials = 1 << 11,
    RestrictedLogon = 1 << 12,
}

/// <summary><c>TS_TIME_ZONE_INFORMATION</c>. The biases are in minutes: UTC is the local time plus the bias.</summary>
public sealed record ClientTimeZone
{
    internal const int Size = 172;

    public int Bias { get; init; }

    public string StandardName { get; init; } = "";

    /// <summary>
    /// When standard time starts, as in <c>TIME_ZONE_INFORMATION</c>: the year 0 is a day of the week each year.
    /// </summary>
    public SystemTime StandardDate { get; init; } = new();

    public int StandardBias { get; init; }

    public string DaylightName { get; init; } = "";

    public SystemTime DaylightDate { get; init; } = new();

    public int DaylightBias { get; init; }

    internal static ClientTimeZone Decode(ReadOnlySpan<byte> buffer) => new()
    {
        Bias = buffer.I32(0),
        StandardName = buffer.Text(4, 32),
        StandardDate = ToDate(buffer[68..]),
        StandardBias = buffer.I32(84),
        DaylightName = buffer.Text(88, 32),
        DaylightDate = ToDate(buffer[152..]),
        DaylightBias = buffer.I32(168),
    };

    internal void Encode(Span<byte> buffer)
    {
        buffer.Put(0, (uint)Bias);
        buffer.Put(4, StandardName, 32);
        Put(buffer[68..], StandardDate);
        buffer.Put(84, (uint)StandardBias);
        buffer.Put(88, DaylightName, 32);
        Put(buffer[152..], DaylightDate);
        buffer.Put(168, (uint)DaylightBias);
    }

    private static SystemTime ToDate(ReadOnlySpan<byte> buffer) => new()
    {
        Year = buffer.U16(0),
        Month = buffer.U16(2),
        DayOfWeek = buffer.U16(4),
        Day = buffer.U16(6),
        Hour = buffer.U16(8),
        Minute = buffer.U16(10),
        Second = buffer.U16(12),
        Milliseconds = buffer.U16(14),
    };

    private static void Put(Span<byte> buffer, SystemTime date)
    {
        ReadOnlySpan<ushort> members =
        [
            date.Year, date.Month, date.DayOfWeek, date.Day, date.Hour, date.Minute, date.Second, date.Milliseconds,
        ];
        for (var i = 0; i < members.Length; i++)
        {
            buffer.Put(i * 2, members[i]);
        }
    }
}

/// <summary>The client connected to a session: <c>WINSTATIONCLIENT</c> (MS-TSTS 2.2.2.19).</summary>
public sealed record SessionClient
{
    internal const int Size = 2296;

    /// <summary>Up to the protocol: enough to know the client, when the rest is missing.</summary>
    private const int MinimumSize = 1268;

    public SessionClientOptions Options { get; init; }

    /// <summary>The name of the client's computer.</summary>
    public string ComputerName { get; init; } = "";

    public string Domain { get; init; } = "";

    public string UserName { get; init; } = "";

    public string WorkingDirectory { get; init; } = "";

    public string InitialProgram { get; init; } = "";

    public uint SerialNumber { get; init; }

    public byte EncryptionLevel { get; init; }

    /// <summary>The <c>AF_*</c> value of <see cref="Address"/>.</summary>
    public uint AddressFamily { get; init; }

    /// <summary>The address that the client gives as its own, which may be a private one behind a NAT.</summary>
    public string Address { get; init; } = "";

    public ushort HorizontalResolution { get; init; }

    public ushort VerticalResolution { get; init; }

    public ushort ColorDepth { get; init; }

    /// <summary>0 for the console, 2 for RDP.</summary>
    public ushort ProtocolType { get; init; }

    public uint KeyboardLayout { get; init; }

    public uint KeyboardType { get; init; }

    public uint KeyboardSubType { get; init; }

    public uint KeyboardFunctionKeys { get; init; }

    public string ImeFileName { get; init; } = "";

    /// <summary>The directory of the client's program.</summary>
    public string ClientDirectory { get; init; } = "";

    public string ClientLicense { get; init; } = "";

    public string ClientModem { get; init; } = "";

    public uint BuildNumber { get; init; }

    public uint HardwareId { get; init; }

    public ushort ProductId { get; init; }

    public ushort HostOutputBufferCount { get; init; }

    public ushort ClientOutputBufferCount { get; init; }

    public ushort OutputBufferLength { get; init; }

    public string AudioDriverName { get; init; } = "";

    public ClientTimeZone TimeZone { get; init; } = new();

    /// <summary>The session of the client on its own computer.</summary>
    public int ClientSessionId { get; init; }

    public string DigitalProductId { get; init; } = "";

    public uint PerformanceFlags { get; init; }

    public uint ActiveInputLocale { get; init; }

    /// <summary>Reads the structure. The password it may hold is ignored.</summary>
    public static SessionClient Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, MinimumSize, "WINSTATIONCLIENT");
        if (buffer.Length < Size)
        {
            // What is missing reads as zeros.
            var whole = new byte[Size];
            buffer.CopyTo(whole);
            buffer = whole;
        }

        return new SessionClient
        {
            Options = (SessionClientOptions)buffer.U32(0),
            ComputerName = buffer.Text(4, 21),
            Domain = buffer.Text(46, 18),
            UserName = buffer.Text(82, 21),
            WorkingDirectory = buffer.Text(154, 257),
            InitialProgram = buffer.Text(668, 257),
            SerialNumber = buffer.U32(1184),
            EncryptionLevel = buffer[1188],
            AddressFamily = buffer.U32(1192),
            Address = buffer.Text(1196, 31),
            HorizontalResolution = buffer.U16(1258),
            VerticalResolution = buffer.U16(1260),
            ColorDepth = buffer.U16(1262),
            ProtocolType = buffer.U16(1264),
            KeyboardLayout = buffer.U32(1268),
            KeyboardType = buffer.U32(1272),
            KeyboardSubType = buffer.U32(1276),
            KeyboardFunctionKeys = buffer.U32(1280),
            ImeFileName = buffer.Text(1284, 33),
            ClientDirectory = buffer.Text(1350, 257),
            ClientLicense = buffer.Text(1864, 33),
            ClientModem = buffer.Text(1930, 41),
            BuildNumber = buffer.U32(2012),
            HardwareId = buffer.U32(2016),
            ProductId = buffer.U16(2020),
            HostOutputBufferCount = buffer.U16(2022),
            ClientOutputBufferCount = buffer.U16(2024),
            OutputBufferLength = buffer.U16(2026),
            AudioDriverName = buffer.Text(2028, 9),
            TimeZone = ClientTimeZone.Decode(buffer.Slice(2048, ClientTimeZone.Size)),
            ClientSessionId = buffer.I32(2220),
            DigitalProductId = buffer.Text(2224, 32),
            PerformanceFlags = buffer.U32(2288),
            ActiveInputLocale = buffer.U32(2292),
        };
    }

    /// <summary>The structure, with an empty password.</summary>
    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, (uint)Options);
        buffer.Put(4, ComputerName, 21);
        buffer.Put(46, Domain, 18);
        buffer.Put(82, UserName, 21);
        buffer.Put(154, WorkingDirectory, 257);
        buffer.Put(668, InitialProgram, 257);
        buffer.Put(1184, SerialNumber);
        buffer[1188] = EncryptionLevel;
        buffer.Put(1192, AddressFamily);
        buffer.Put(1196, Address, 31);
        buffer.Put(1258, HorizontalResolution);
        buffer.Put(1260, VerticalResolution);
        buffer.Put(1262, ColorDepth);
        buffer.Put(1264, ProtocolType);
        buffer.Put(1268, KeyboardLayout);
        buffer.Put(1272, KeyboardType);
        buffer.Put(1276, KeyboardSubType);
        buffer.Put(1280, KeyboardFunctionKeys);
        buffer.Put(1284, ImeFileName, 33);
        buffer.Put(1350, ClientDirectory, 257);
        buffer.Put(1864, ClientLicense, 33);
        buffer.Put(1930, ClientModem, 41);
        buffer.Put(2012, BuildNumber);
        buffer.Put(2016, HardwareId);
        buffer.Put(2020, ProductId);
        buffer.Put(2022, HostOutputBufferCount);
        buffer.Put(2024, ClientOutputBufferCount);
        buffer.Put(2026, OutputBufferLength);
        buffer.Put(2028, AudioDriverName, 9);
        TimeZone.Encode(buffer.Slice(2048, ClientTimeZone.Size));
        buffer.Put(2220, (uint)ClientSessionId);
        buffer.Put(2224, DigitalProductId, 32);
        buffer.Put(2288, PerformanceFlags);
        buffer.Put(2292, ActiveInputLocale);
        return bytes;
    }
}

/// <summary><c>PROTOCOLCOUNTERS</c>: what went through a session in one direction.</summary>
public sealed record ProtocolCounters
{
    internal const int Size = 460;

    public uint DriverBytes { get; init; }

    public uint DriverFrames { get; init; }

    /// <summary>How often there was no output buffer.</summary>
    public uint OutputBufferWaits { get; init; }

    /// <summary>The frames of the transport.</summary>
    public uint Frames { get; init; }

    /// <summary>The bytes of the transport.</summary>
    public uint Bytes { get; init; }

    public uint CompressedBytes { get; init; }

    public uint CompressFlushes { get; init; }

    public uint Errors { get; init; }

    public uint Timeouts { get; init; }

    public uint AsyncFramingErrors { get; init; }

    public uint AsyncOverrunErrors { get; init; }

    public uint AsyncOverflowErrors { get; init; }

    public uint AsyncParityErrors { get; init; }

    public uint TransportErrors { get; init; }

    /// <summary>0 for the console, 2 for RDP.</summary>
    public ushort ProtocolType { get; init; }

    /// <summary>The counters of the protocol, up to 400 bytes, which are not documented.</summary>
    public byte[] Specific { get; init; } = [];

    internal static ProtocolCounters Decode(ReadOnlySpan<byte> buffer) => new()
    {
        DriverBytes = buffer.U32(0),
        DriverFrames = buffer.U32(4),
        OutputBufferWaits = buffer.U32(8),
        Frames = buffer.U32(12),
        Bytes = buffer.U32(16),
        CompressedBytes = buffer.U32(20),
        CompressFlushes = buffer.U32(24),
        Errors = buffer.U32(28),
        Timeouts = buffer.U32(32),
        AsyncFramingErrors = buffer.U32(36),
        AsyncOverrunErrors = buffer.U32(40),
        AsyncOverflowErrors = buffer.U32(44),
        AsyncParityErrors = buffer.U32(48),
        TransportErrors = buffer.U32(52),
        ProtocolType = buffer.U16(56),
        Specific = Structure.Take(buffer[60..], buffer.U16(58), "the protocol part of PROTOCOLCOUNTERS").ToArray(),
    };

    internal void Encode(Span<byte> buffer)
    {
        ReadOnlySpan<uint> counters =
        [
            DriverBytes, DriverFrames, OutputBufferWaits, Frames, Bytes, CompressedBytes, CompressFlushes,
            Errors, Timeouts,
            AsyncFramingErrors, AsyncOverrunErrors, AsyncOverflowErrors, AsyncParityErrors, TransportErrors,
        ];
        for (var i = 0; i < counters.Length; i++)
        {
            buffer.Put(i * 4, counters[i]);
        }

        buffer.Put(56, ProtocolType);
        buffer.Put(58, checked((ushort)Specific.Length));
        Specific.CopyTo(buffer[60..]);
    }
}

/// <summary>
/// <c>PROTOCOLSTATUS</c>, and <c>PROTOCOLSTATUSEX</c> when there are <see cref="ExtendedCounters"/>: the traffic of a
/// session.
/// </summary>
public sealed record ProtocolStatus
{
    internal const int Size = 1012;
    internal const int ExtendedSize = 1032;

    public ProtocolCounters Output { get; init; } = new();

    public ProtocolCounters Input { get; init; } = new();

    /// <summary>The protocol of <see cref="CacheStatistics"/>.</summary>
    public ushort CacheProtocolType { get; init; }

    /// <summary>The cache statistics of the protocol, up to 80 bytes, which are not documented.</summary>
    public byte[] CacheStatistics { get; init; } = [];

    public uint AsyncSignal { get; init; }

    public uint AsyncSignalMask { get; init; }

    /// <summary>The two counters of the extended structure, which are not documented; null without them.</summary>
    public ulong[]? ExtendedCounters { get; init; }

    /// <summary>Reads the structure; the extended one if the buffer is long enough for it.</summary>
    public static ProtocolStatus Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "PROTOCOLSTATUS");
        return new ProtocolStatus
        {
            Output = ProtocolCounters.Decode(buffer[..ProtocolCounters.Size]),
            Input = ProtocolCounters.Decode(buffer.Slice(460, ProtocolCounters.Size)),
            CacheProtocolType = buffer.U16(920),
            CacheStatistics = Structure.Take(buffer.Slice(924, 80), buffer.U16(922), "CACHE_STATISTICS").ToArray(),
            AsyncSignal = buffer.U32(1004),
            AsyncSignalMask = buffer.U32(1008),
            ExtendedCounters = buffer.Length >= ExtendedSize ? [buffer.U64(1016), buffer.U64(1024)] : null,
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[ExtendedCounters is null ? Size : ExtendedSize];
        Encode(bytes);
        if (ExtendedCounters is not null)
        {
            if (ExtendedCounters.Length != 2)
            {
                throw new InvalidOperationException("PROTOCOLSTATUSEX has two counters");
            }

            bytes.AsSpan().Put(1016, ExtendedCounters[0]);
            bytes.AsSpan().Put(1024, ExtendedCounters[1]);
        }

        return bytes;
    }

    /// <summary>Writes the structure without the extended counters.</summary>
    internal void Encode(Span<byte> buffer)
    {
        Output.Encode(buffer[..ProtocolCounters.Size]);
        Input.Encode(buffer.Slice(460, ProtocolCounters.Size));
        buffer.Put(920, CacheProtocolType);
        buffer.Put(922, checked((ushort)CacheStatistics.Length));
        CacheStatistics.CopyTo(buffer.Slice(924, 80));
        buffer.Put(1004, AsyncSignal);
        buffer.Put(1008, AsyncSignalMask);
    }
}

/// <summary><c>WINSTATIONINFORMATION</c>: the state, the user, the times and the traffic of a session.</summary>
public sealed record WinStationInformation
{
    internal const int Size = 1216;

    public SessionState State { get; init; }

    /// <summary>The WinStation.</summary>
    public string Name { get; init; } = "";

    public int SessionId { get; init; }

    /// <summary>In UTC, as the other times; null when it does not apply.</summary>
    public DateTime? ConnectTime { get; init; }

    public DateTime? DisconnectTime { get; init; }

    public DateTime? LastInputTime { get; init; }

    public DateTime? LogonTime { get; init; }

    public ProtocolStatus Status { get; init; } = new();

    public string Domain { get; init; } = "";

    public string UserName { get; init; } = "";

    /// <summary>The time of the server.</summary>
    public DateTime? CurrentTime { get; init; }

    public static WinStationInformation Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONINFORMATION");
        return new WinStationInformation
        {
            State = (SessionState)buffer.I32(0),
            Name = buffer.Text(4, 33),
            SessionId = buffer.I32(72),
            ConnectTime = buffer.Time(80),
            DisconnectTime = buffer.Time(88),
            LastInputTime = buffer.Time(96),
            LogonTime = buffer.Time(104),
            Status = ProtocolStatus.Decode(buffer.Slice(112, ProtocolStatus.Size)),
            Domain = buffer.Text(1124, 18),
            UserName = buffer.Text(1160, 21),
            CurrentTime = buffer.Time(1208),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, (uint)State);
        buffer.Put(4, Name, 33);
        buffer.Put(72, (uint)SessionId);
        buffer.Put(80, ConnectTime);
        buffer.Put(88, DisconnectTime);
        buffer.Put(96, LastInputTime);
        buffer.Put(104, LogonTime);
        Status.Encode(buffer.Slice(112, ProtocolStatus.Size));
        buffer.Put(1124, Domain, 18);
        buffer.Put(1160, UserName, 21);
        buffer.Put(1208, CurrentTime);
        return bytes;
    }
}

/// <summary>
/// <c>SESSIONID</c>, called <c>LOGONID</c> in the text: a session in the answer of <c>RpcWinStationEnumerate</c>.
/// </summary>
public sealed record WinStationSession
{
    internal const int Size = 76;

    public int Id { get; init; }

    /// <summary>The WinStation.</summary>
    public string Name { get; init; } = "";

    public SessionState State { get; init; }

    /// <summary>Reads one structure after the other, up to the end of the buffer.</summary>
    public static IReadOnlyList<WinStationSession> DecodeAll(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length % Size != 0)
        {
            throw new WireFormatException($"{buffer.Length} bytes are not a number of SESSIONID structures");
        }

        var sessions = new WinStationSession[buffer.Length / Size];
        for (var i = 0; i < sessions.Length; i++)
        {
            var session = buffer.Slice(i * Size, Size);
            sessions[i] = new WinStationSession
            {
                Id = session.I32(0),
                Name = session.Text(4, 33),
                State = (SessionState)session.I32(72),
            };
        }

        return sessions;
    }

    public static byte[] EncodeAll(IReadOnlyList<WinStationSession> sessions)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        var bytes = new byte[sessions.Count * Size];
        for (var i = 0; i < sessions.Count; i++)
        {
            var buffer = bytes.AsSpan(i * Size, Size);
            buffer.Put(0, (uint)sessions[i].Id);
            buffer.Put(4, sessions[i].Name, 33);
            buffer.Put(72, (uint)sessions[i].State);
        }

        return bytes;
    }
}

/// <summary>What limits the sessions of a server (<c>LOADFACTORTYPE</c>).</summary>
public enum LoadFactor : uint
{
    Error,
    PagedPool,
    NonPagedPool,
    AvailablePages,
    SystemPageTableEntries,
    Processor,
}

/// <summary><c>WINSTATIONLOADINDICATORDATA</c>: how much more a server can take.</summary>
public sealed record LoadIndicator
{
    internal const int Size = 72;

    /// <summary>How many more sessions there may be.</summary>
    public uint RemainingSessions { get; init; }

    public LoadFactor LoadFactor { get; init; }

    public uint TotalSessions { get; init; }

    public uint DisconnectedSessions { get; init; }

    /// <summary>The idle time of the processors, to compare with <see cref="TotalProcessorTime"/>.</summary>
    public ulong IdleProcessorTime { get; init; }

    public ulong TotalProcessorTime { get; init; }

    /// <summary><see cref="RemainingSessions"/> before any correction.</summary>
    public uint RawSessions { get; init; }

    public static LoadIndicator Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONLOADINDICATORDATA");
        return new LoadIndicator
        {
            RemainingSessions = buffer.U32(0),
            LoadFactor = (LoadFactor)buffer.U32(4),
            TotalSessions = buffer.U32(8),
            DisconnectedSessions = buffer.U32(12),
            IdleProcessorTime = buffer.U64(16),
            TotalProcessorTime = buffer.U64(24),
            RawSessions = buffer.U32(32),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, RemainingSessions);
        buffer.Put(4, (uint)LoadFactor);
        buffer.Put(8, TotalSessions);
        buffer.Put(12, DisconnectedSessions);
        buffer.Put(16, IdleProcessorTime);
        buffer.Put(24, TotalProcessorTime);
        buffer.Put(32, RawSessions);
        return bytes;
    }
}

/// <summary><c>SHADOWSTATECLASS</c>.</summary>
public enum ShadowState : uint
{
    None,

    /// <summary>The session watches another one.</summary>
    Shadowing,

    /// <summary>Another session watches this one.</summary>
    Shadowed,
}

/// <summary>Whether a session may be shadowed, with or without control, and with or without asking its user.</summary>
public enum ShadowPolicy : uint
{
    Disabled,
    ControlWithPermission,
    ControlWithoutPermission,
    ViewWithPermission,
    ViewWithoutPermission,
}

/// <summary><c>WINSTATIONSHADOW</c>.</summary>
public sealed record ShadowInformation
{
    internal const int Size = 16;

    public ShadowState State { get; init; }

    public ShadowPolicy Policy { get; init; }

    /// <summary>The other session.</summary>
    public int SessionId { get; init; }

    public uint ProtocolType { get; init; }

    public static ShadowInformation Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONSHADOW");
        return new ShadowInformation
        {
            State = (ShadowState)buffer.U32(0),
            Policy = (ShadowPolicy)buffer.U32(4),
            SessionId = buffer.I32(8),
            ProtocolType = buffer.U32(12),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, (uint)State);
        buffer.Put(4, (uint)Policy);
        buffer.Put(8, (uint)SessionId);
        buffer.Put(12, ProtocolType);
        return bytes;
    }
}

/// <summary>
/// <c>WINSTATIONPRODID</c>: the computers and the sessions of a client that is itself in a remote session.
/// </summary>
public sealed record ProductIds
{
    internal const int Size = 204;

    public string ProductId { get; init; } = "";

    public string ClientProductId { get; init; } = "";

    public string OuterMostProductId { get; init; } = "";

    public int SessionId { get; init; }

    public int ClientSessionId { get; init; }

    public int OuterMostSessionId { get; init; }

    public static ProductIds Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONPRODID");
        return new ProductIds
        {
            ProductId = buffer.Text(0, 32),
            ClientProductId = buffer.Text(64, 32),
            OuterMostProductId = buffer.Text(128, 32),
            SessionId = buffer.I32(192),
            ClientSessionId = buffer.I32(196),
            OuterMostSessionId = buffer.I32(200),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, ProductId, 32);
        buffer.Put(64, ClientProductId, 32);
        buffer.Put(128, OuterMostProductId, 32);
        buffer.Put(192, (uint)SessionId);
        buffer.Put(196, (uint)ClientSessionId);
        buffer.Put(200, (uint)OuterMostSessionId);
        return bytes;
    }
}

/// <summary><c>WINSTATIONREMOTEADDRESS</c>, a <c>sockaddr</c> with the alignment of C.</summary>
public static class WinStationRemoteAddress
{
    internal const int Size = 32;

    /// <summary>Reads the address; null for a session without a remote client, whose family is 0.</summary>
    public static IPEndPoint? Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONREMOTEADDRESS");
        var port = BinaryPrimitives.ReadUInt16BigEndian(buffer[4..]);
        return buffer.U16(0) switch
        {
            0 => null,
            2 => new IPEndPoint(new IPAddress(buffer.Slice(8, 4)), port),
            23 => new IPEndPoint(new IPAddress(buffer.Slice(12, 16), buffer.U32(28)), port),
            var family => throw new WireFormatException($"WINSTATIONREMOTEADDRESS: unknown family {family}"),
        };
    }

    public static byte[] Encode(IPEndPoint? address)
    {
        var bytes = new byte[Size];
        if (address is null)
        {
            return bytes;
        }

        var buffer = bytes.AsSpan();
        var octets = address.Address.GetAddressBytes();
        var isV6 = octets.Length == 16;
        buffer.Put(0, isV6 ? (ushort)23 : (ushort)2);
        BinaryPrimitives.WriteUInt16BigEndian(buffer[4..], (ushort)address.Port);
        octets.CopyTo(buffer[(isV6 ? 12 : 8)..]);
        if (isV6)
        {
            buffer.Put(28, (uint)address.Address.ScopeId);
        }

        return bytes;
    }
}

/// <summary><c>WINSTATIONVIDEODATA</c>.</summary>
public sealed record VideoMode(ushort HorizontalResolution, ushort VerticalResolution, ushort ColorDepth)
{
    internal const int Size = 6;

    public static VideoMode Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONVIDEODATA");
        return new VideoMode(buffer.U16(0), buffer.U16(2), buffer.U16(4));
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, HorizontalResolution);
        buffer.Put(2, VerticalResolution);
        buffer.Put(4, ColorDepth);
        return bytes;
    }
}

/// <summary>
/// <c>WINSTATIONUSERTOKEN</c>: the caller names its process and thread, and gets a handle in that process. Handles
/// have the size of the server's pointers.
/// </summary>
public sealed record UserTokenHandle(ulong ProcessId, ulong ThreadId, ulong Handle)
{
    internal const int Size = 24;
    internal const int Size32 = 12;

    /// <summary>
    /// Reads the structure of a server of 64 bits, or that of 32 bits if the buffer is too short for it.
    /// </summary>
    public static UserTokenHandle Decode(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length >= Size)
        {
            return new UserTokenHandle(buffer.U64(0), buffer.U64(8), buffer.U64(16));
        }

        Structure.Take(buffer, Size32, "WINSTATIONUSERTOKEN");
        return new UserTokenHandle(buffer.U32(0), buffer.U32(4), buffer.U32(8));
    }

    /// <summary>The structure for a server of 64 bits.</summary>
    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, ProcessId);
        buffer.Put(8, ThreadId);
        buffer.Put(16, Handle);
        return bytes;
    }
}

/// <summary><c>TS_TRACE</c>: what a server writes to its trace file.</summary>
public sealed record TraceSettings
{
    internal const int Size = 652;

    /// <summary>The file; empty to stop.</summary>
    public string FileName { get; init; } = "";

    /// <summary>Whether to write to the debugger too.</summary>
    public bool ToDebugger { get; init; }

    public bool HasTimestamps { get; init; }

    /// <summary>The <c>TC_*</c> bits.</summary>
    public uint Classes { get; init; }

    /// <summary>The <c>TT_*</c> bits.</summary>
    public uint Types { get; init; }

    public string Options { get; init; } = "";

    public static TraceSettings Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "TS_TRACE");
        return new TraceSettings
        {
            FileName = buffer.Text(0, 256),
            ToDebugger = buffer[512] != 0,
            HasTimestamps = buffer[513] != 0,
            Classes = buffer.U32(516),
            Types = buffer.U32(520),
            Options = buffer.Text(524, 64),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, FileName, 256);
        buffer[512] = ToDebugger ? (byte)1 : (byte)0;
        buffer[513] = HasTimestamps ? (byte)1 : (byte)0;
        buffer.Put(516, Classes);
        buffer.Put(520, Types);
        buffer.Put(524, Options, 64);
        return bytes;
    }
}

/// <summary><c>WINSTATIONCLIENTDATA</c> and the data that follows it, for the client of a session.</summary>
public sealed record ClientData
{
    internal const int HeaderSize = 9;

    /// <summary>The name of the data, of up to 7 ASCII characters.</summary>
    public string Name { get; init; } = "";

    /// <summary>Whether <see cref="Data"/> is UTF-16 text.</summary>
    public bool IsUnicode { get; init; }

    public byte[] Data { get; init; } = [];

    /// <summary>
    /// Reads the buffer of <c>WinStationClientData</c>: a <c>VARDATA_WIRE</c>, then the structure and its data.
    /// </summary>
    public static ClientData Decode(ReadOnlySpan<byte> buffer)
    {
        var data = VariableData.Take(buffer, 0, "WINSTATIONCLIENTDATA");
        Structure.Take(data, HeaderSize, "WINSTATIONCLIENTDATA");
        var name = data[..8];
        var end = name.IndexOf((byte)0);
        return new ClientData
        {
            Name = Encoding.Latin1.GetString(end < 0 ? name : name[..end]),
            IsUnicode = data[8] != 0,
            Data = data[HeaderSize..].ToArray(),
        };
    }

    public byte[] Encode()
    {
        if (Name.Length > 7 || !Ascii.IsValid(Name))
        {
            throw new InvalidOperationException("the name of client data has up to 7 ASCII characters");
        }

        var data = new byte[HeaderSize + Data.Length];
        Encoding.ASCII.GetBytes(Name, data);
        data[8] = IsUnicode ? (byte)1 : (byte)0;
        Data.CopyTo(data, HeaderSize);
        return VariableData.Wrap(data);
    }
}

/// <summary>
/// <c>WINSTATIONVALIDATIONINFORMATION</c>: the license of a client. It has 16932 bytes, more than the 8192 that
/// <c>RpcQuerySessionData</c> may return, so that call can only give its start.
/// </summary>
public sealed record LicenseValidation
{
    internal const int Size = 16932;

    public string CompanyName { get; init; } = "";

    public string ProductId { get; init; } = "";

    public byte[] License { get; init; } = [];

    public byte[] HardwareId { get; init; } = [];

    public static LicenseValidation Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONVALIDATIONINFORMATION");
        return new LicenseValidation
        {
            CompanyName = buffer.Text(0, 256),
            ProductId = buffer.Text(512, 4),
            License = Counted(buffer.Slice(520, 16384), buffer.U32(16904)),
            HardwareId = Counted(buffer.Slice(16908, 20), buffer.U32(16928)),
        };

        static byte[] Counted(ReadOnlySpan<byte> room, uint length) => length <= room.Length
            ? room[..(int)length].ToArray()
            : throw new WireFormatException(
                $"WINSTATIONVALIDATIONINFORMATION: {length} bytes in a buffer of {room.Length}");
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, CompanyName, 256);
        buffer.Put(512, ProductId, 4);
        License.CopyTo(buffer.Slice(520, 16384));
        buffer.Put(16904, (uint)License.Length);
        HardwareId.CopyTo(buffer.Slice(16908, 20));
        buffer.Put(16928, (uint)HardwareId.Length);
        return bytes;
    }
}

/// <summary>
/// <c>VARDATA_WIRE</c>: where a structure is in a buffer. The offset is from the start of the buffer.
/// </summary>
internal static class VariableData
{
    public const int Size = 4;

    /// <summary>What the <c>VARDATA_WIRE</c> at <paramref name="position"/> points to.</summary>
    public static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> buffer, int position, string name)
    {
        Structure.Take(buffer, position, Size, "VARDATA_WIRE");
        return Structure.Take(buffer, buffer.U16(position + 2), buffer.U16(position), name);
    }

    public static void Put(Span<byte> buffer, int position, int offset, int size)
    {
        buffer.Put(position, checked((ushort)size));
        buffer.Put(position + 2, checked((ushort)offset));
    }

    /// <summary>A structure that follows its <c>VARDATA_WIRE</c>.</summary>
    public static byte[] Wrap(ReadOnlySpan<byte> structure)
    {
        var buffer = new byte[Size + structure.Length];
        Put(buffer, 0, Size, structure.Length);
        structure.CopyTo(buffer.AsSpan(Size));
        return buffer;
    }
}
