using System.Text;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

// The C structures that configure WinStations, of MS-TSTS 2.2.2 and 6.5: see SessionStructures.cs.

/// <summary><c>WINSTATIONCREATE</c>.</summary>
public sealed record WinStationCreateInformation(bool IsEnabled, uint MaximumInstances)
{
    internal const int Size = 8;

    public static WinStationCreateInformation Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONCREATE");
        return new WinStationCreateInformation((buffer.U32(0) & 1) != 0, buffer.U32(4));
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, IsEnabled ? 1u : 0);
        buffer.Put(4, MaximumInstances);
        return bytes;
    }
}

/// <summary>
/// The bits of <c>USERCONFIG</c>, the second word in the upper half. Those named <c>Inherit...</c> take a member from
/// the configuration of the user or of the client.
/// </summary>
[Flags]
public enum UserConfigurationOptions : ulong
{
    None = 0,
    InheritAutoLogon = 1UL << 0,
    InheritResetBroken = 1UL << 1,
    InheritReconnectSame = 1UL << 2,
    InheritInitialProgram = 1UL << 3,
    InheritCallback = 1UL << 4,
    InheritCallbackNumber = 1UL << 5,
    InheritShadow = 1UL << 6,
    InheritMaxSessionTime = 1UL << 7,
    InheritMaxDisconnectionTime = 1UL << 8,
    InheritMaxIdleTime = 1UL << 9,
    InheritAutoClient = 1UL << 10,
    InheritSecurity = 1UL << 11,
    PromptForPassword = 1UL << 12,
    ResetBroken = 1UL << 13,
    ReconnectSame = 1UL << 14,
    LogonDisabled = 1UL << 15,
    WallpaperDisabled = 1UL << 16,
    AutoClientDrives = 1UL << 17,
    AutoClientPrinters = 1UL << 18,
    ForceClientDefaultPrinter = 1UL << 19,
    RequireEncryption = 1UL << 20,
    DisableEncryption = 1UL << 21,
    Unused = 1UL << 22,
    HomeDirectoryMapRoot = 1UL << 23,
    UseDefaultGina = 1UL << 24,
    CursorBlinkDisabled = 1UL << 25,
    PublishedApplication = 1UL << 26,
    HideTitleBar = 1UL << 27,
    Maximize = 1UL << 28,
    DisablePrinterRedirection = 1UL << 29,
    DisableDriveRedirection = 1UL << 30,
    DisablePortRedirection = 1UL << 31,
    DisableLptRedirection = 1UL << 32,
    DisableClipboard = 1UL << 33,
    DisableExecution = 1UL << 34,
    DisableAudio = 1UL << 35,
    DisableAutoReconnect = 1UL << 36,
    InheritColorDepth = 1UL << 40,
    ErrorInvalidProfile = 1UL << 41,
    PasswordIsSmartCardPin = 1UL << 42,
    DisablePlugAndPlayRedirection = 1UL << 43,
}

/// <summary><c>CALLBACKCLASS</c>: whether a modem calls the user back.</summary>
public enum CallbackPolicy : uint
{
    Disabled,

    /// <summary>At the number that the user gives.</summary>
    Roving,

    /// <summary>At <see cref="UserConfiguration.CallbackNumber"/>.</summary>
    Fixed,
}

/// <summary>
/// <c>USERCONFIG</c>: what the sessions of a WinStation or of a user may do. The times are in milliseconds, 0 for no
/// limit.
/// </summary>
public sealed record UserConfiguration
{
    internal const int Size = 2536;
    private const ulong ColorDepthMask = 7UL << 37;

    public UserConfigurationOptions Options { get; init; }

    /// <summary>The most colors: 1 for 8 bits, 2 for 15, 3 for 16, 4 for 24 and 5 for 32.</summary>
    public byte ColorDepth { get; init; }

    /// <summary>The user of an automatic logon.</summary>
    public string UserName { get; init; } = "";

    public string Domain { get; init; } = "";

    /// <summary>The password of an automatic logon. The text of this record does not show it.</summary>
    public string Password { get; init; } = "";

    public string WorkingDirectory { get; init; } = "";

    public string InitialProgram { get; init; } = "";

    public string CallbackNumber { get; init; } = "";

    public CallbackPolicy Callback { get; init; }

    public ShadowPolicy Shadow { get; init; }

    public uint MaximumConnectionTime { get; init; }

    public uint MaximumDisconnectionTime { get; init; }

    public uint MaximumIdleTime { get; init; }

    public uint KeyboardLayout { get; init; }

    public byte MinimumEncryptionLevel { get; init; }

    public string NetWareLogonServer { get; init; } = "";

    public string PublishedName { get; init; } = "";

    public string ProfilePath { get; init; } = "";

    public string HomeDirectory { get; init; } = "";

    public string HomeDirectoryDrive { get; init; } = "";

    public static UserConfiguration Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "USERCONFIG");
        return new UserConfiguration
        {
            Options = (UserConfigurationOptions)(buffer.U64(0) & ~ColorDepthMask),
            ColorDepth = (byte)((buffer.U64(0) & ColorDepthMask) >> 37),
            UserName = buffer.Text(8, 21),
            Domain = buffer.Text(50, 18),
            Password = buffer.Text(86, 15),
            WorkingDirectory = buffer.Text(116, 257),
            InitialProgram = buffer.Text(630, 257),
            CallbackNumber = buffer.Text(1144, 51),
            Callback = (CallbackPolicy)buffer.U32(1248),
            Shadow = (ShadowPolicy)buffer.U32(1252),
            MaximumConnectionTime = buffer.U32(1256),
            MaximumDisconnectionTime = buffer.U32(1260),
            MaximumIdleTime = buffer.U32(1264),
            KeyboardLayout = buffer.U32(1268),
            MinimumEncryptionLevel = buffer[1272],
            NetWareLogonServer = buffer.Text(1274, 48),
            PublishedName = buffer.Text(1370, 65),
            ProfilePath = buffer.Text(1500, 257),
            HomeDirectory = buffer.Text(2014, 257),
            HomeDirectoryDrive = buffer.Text(2528, 4),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, ((ulong)Options & ~ColorDepthMask) | ((ulong)ColorDepth << 37 & ColorDepthMask));
        buffer.Put(8, UserName, 21);
        buffer.Put(50, Domain, 18);
        buffer.Put(86, Password, 15);
        buffer.Put(116, WorkingDirectory, 257);
        buffer.Put(630, InitialProgram, 257);
        buffer.Put(1144, CallbackNumber, 51);
        buffer.Put(1248, (uint)Callback);
        buffer.Put(1252, (uint)Shadow);
        buffer.Put(1256, MaximumConnectionTime);
        buffer.Put(1260, MaximumDisconnectionTime);
        buffer.Put(1264, MaximumIdleTime);
        buffer.Put(1268, KeyboardLayout);
        buffer[1272] = MinimumEncryptionLevel;
        buffer.Put(1274, NetWareLogonServer, 48);
        buffer.Put(1370, PublishedName, 65);
        buffer.Put(1500, ProfilePath, 257);
        buffer.Put(2014, HomeDirectory, 257);
        buffer.Put(2528, HomeDirectoryDrive, 4);
        return bytes;
    }

    /// <summary>Without the password.</summary>
    public override string ToString() => $"{nameof(UserConfiguration)} {{ {nameof(UserName)} = {UserName} }}";
}

/// <summary><c>WDCONFIG</c>: the protocol driver of a WinStation.</summary>
public sealed record DriverConfiguration
{
    internal const int Size = 300;

    public string Name { get; init; } = "";

    public string DllName { get; init; } = "";

    /// <summary>What the service uses to talk to the driver.</summary>
    public string ServiceDllName { get; init; } = "";

    /// <summary>The <c>WDF_*</c> bits.</summary>
    public uint Flags { get; init; }

    public uint InputBufferLength { get; init; }

    public string ConfigurationDllName { get; init; } = "";

    /// <summary>What the names of the sessions start with, such as <c>RDP</c>.</summary>
    public string Prefix { get; init; } = "";

    public static DriverConfiguration Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WDCONFIG");
        return new DriverConfiguration
        {
            Name = buffer.Text(0, 33),
            DllName = buffer.Text(66, 33),
            ServiceDllName = buffer.Text(132, 33),
            Flags = buffer.U32(200),
            InputBufferLength = buffer.U32(204),
            ConfigurationDllName = buffer.Text(208, 33),
            Prefix = buffer.Text(274, 13),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, Name, 33);
        buffer.Put(66, DllName, 33);
        buffer.Put(132, ServiceDllName, 33);
        buffer.Put(200, Flags);
        buffer.Put(204, InputBufferLength);
        buffer.Put(208, ConfigurationDllName, 33);
        buffer.Put(274, Prefix, 13);
        return bytes;
    }
}

/// <summary><c>CDCONFIG</c>: the driver that makes the connection, for a modem.</summary>
public sealed record ConnectionDriver
{
    internal const int Size = 140;

    /// <summary>0 for none, 1 for a modem.</summary>
    public uint Class { get; init; }

    public string Name { get; init; } = "";

    public string DllName { get; init; } = "";

    public uint Flags { get; init; }

    public static ConnectionDriver Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "CDCONFIG");
        return new ConnectionDriver
        {
            Class = buffer.U32(0),
            Name = buffer.Text(4, 33),
            DllName = buffer.Text(70, 33),
            Flags = buffer.U32(136),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, Class);
        buffer.Put(4, Name, 33);
        buffer.Put(70, DllName, 33);
        buffer.Put(136, Flags);
        return bytes;
    }
}

/// <summary><c>SDCLASS</c>: the kind of a transport.</summary>
public enum TransportClass : uint
{
    None,
    Console,
    Network,
    Async,
    OemTransport,
}

/// <summary><c>NETWORKCONFIG</c>, and <c>OEMTDCONFIG</c>, which is the same.</summary>
public sealed record NetworkTransport(int LanAdapter, string Name, uint Flags);

/// <summary><c>ASYNCCONFIG</c>: a serial line, perhaps with a modem.</summary>
public sealed record AsyncTransport
{
    internal const int Size = 564;

    public string DeviceName { get; init; } = "";

    public string ModemName { get; init; } = "";

    public uint BaudRate { get; init; }

    public uint Parity { get; init; }

    public uint StopBits { get; init; }

    public uint ByteSize { get; init; }

    /// <summary>Bit 0 to react to DSR, bit 1 for a connection driver.</summary>
    public uint Flags { get; init; }

    /// <summary>Bits 0 to 3 for software flow control of what is sent and received, DTR and RTS.</summary>
    public uint FlowControlFlags { get; init; }

    public byte XonCharacter { get; init; }

    public byte XoffCharacter { get; init; }

    /// <summary>0 for none, 1 for hardware, 2 for software.</summary>
    public uint FlowControl { get; init; }

    /// <summary>0 for none, 1 for RTS, 2 for DTR.</summary>
    public uint HardwareReceive { get; init; }

    /// <summary>0 for none, 1 for CTS, 2 for DSR.</summary>
    public uint HardwareTransmit { get; init; }

    /// <summary><c>ASYNCCONNECTCLASS</c>: CTS, DSR, RI, DCD, the first character, or always.</summary>
    public uint ConnectSignal { get; init; }

    /// <summary>Bit 0 to disconnect at a break.</summary>
    public uint ConnectFlags { get; init; }

    public static AsyncTransport Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "ASYNCCONFIG");
        return new AsyncTransport
        {
            DeviceName = buffer.Text(0, 129),
            ModemName = buffer.Text(258, 129),
            BaudRate = buffer.U32(516),
            Parity = buffer.U32(520),
            StopBits = buffer.U32(524),
            ByteSize = buffer.U32(528),
            Flags = buffer.U32(532),
            FlowControlFlags = buffer.U32(536),
            XonCharacter = buffer[540],
            XoffCharacter = buffer[541],
            FlowControl = buffer.U32(544),
            HardwareReceive = buffer.U32(548),
            HardwareTransmit = buffer.U32(552),
            ConnectSignal = buffer.U32(556),
            ConnectFlags = buffer.U32(560),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, DeviceName, 129);
        buffer.Put(258, ModemName, 129);
        buffer.Put(516, BaudRate);
        buffer.Put(520, Parity);
        buffer.Put(524, StopBits);
        buffer.Put(528, ByteSize);
        buffer.Put(532, Flags);
        buffer.Put(536, FlowControlFlags);
        buffer[540] = XonCharacter;
        buffer[541] = XoffCharacter;
        buffer.Put(544, FlowControl);
        buffer.Put(548, HardwareReceive);
        buffer.Put(552, HardwareTransmit);
        buffer.Put(556, ConnectSignal);
        buffer.Put(560, ConnectFlags);
        return bytes;
    }
}

/// <summary><c>PDPARAMS</c>: the parameters of a transport.</summary>
public sealed record TransportParameters
{
    internal const int Size = 568;

    /// <summary>The union alone, without the class in front of it.</summary>
    internal const int UnionSize = Size - 4;

    /// <summary><c>PDPARAMSWIRE</c>: the class and a <c>VARDATA_WIRE</c>.</summary>
    internal const int WireSize = 8;

    public TransportClass Class { get; init; }

    /// <summary>For <see cref="TransportClass.Network"/> and <see cref="TransportClass.OemTransport"/>.</summary>
    public NetworkTransport? Network { get; init; }

    /// <summary>For <see cref="TransportClass.Async"/>.</summary>
    public AsyncTransport? Async { get; init; }

    /// <summary>Reads the buffer of <c>WinStationPdParams</c>.</summary>
    /// <remarks>
    /// The text has the whole <c>PDPARAMS</c> behind the <c>PDPARAMSWIRE</c> here, and only its union in
    /// <c>WinStationPd</c>. The size tells which one it is.
    /// </remarks>
    public static TransportParameters Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, WireSize, "PDPARAMSWIRE");
        var data = VariableData.Take(buffer, 4, "PDPARAMS");
        return data.Length >= Size
            ? DecodeUnion((TransportClass)data.U32(0), data[4..])
            : DecodeUnion((TransportClass)buffer.U32(0), data);
    }

    public byte[] Encode()
    {
        var bytes = new byte[WireSize + Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, (uint)Class);
        VariableData.Put(buffer, 4, WireSize, Size);
        buffer.Put(WireSize, (uint)Class);
        EncodeUnion(buffer.Slice(WireSize + 4, UnionSize));
        return bytes;
    }

    internal static TransportParameters DecodeUnion(TransportClass @class, ReadOnlySpan<byte> buffer)
    {
        if (buffer.IsEmpty)
        {
            // The server has no parameters.
            return new TransportParameters { Class = @class };
        }

        Structure.Take(buffer, UnionSize, "PDPARAMS");
        return new TransportParameters
        {
            Class = @class,
            Network = @class is TransportClass.Network or TransportClass.OemTransport
                ? new NetworkTransport(buffer.I32(0), buffer.Text(4, 129), buffer.U32(264))
                : null,
            Async = @class == TransportClass.Async ? AsyncTransport.Decode(buffer) : null,
        };
    }

    internal void EncodeUnion(Span<byte> buffer)
    {
        if (Class == TransportClass.Async && Async is not null)
        {
            Async.Encode().CopyTo(buffer);
        }
        else if (Network is not null)
        {
            buffer.Put(0, (uint)Network.LanAdapter);
            buffer.Put(4, Network.Name, 129);
            buffer.Put(264, Network.Flags);
        }
    }
}

/// <summary><c>PDCONFIG2</c> and <c>PDPARAMS</c>: a transport driver of a WinStation.</summary>
public sealed record TransportConfiguration
{
    internal const int DriverSize = 168;
    private const int DriverOffset = VariableData.Size + TransportParameters.WireSize;

    /// <summary>The size that the text gives to the buffer, 4 bytes more than what is in it.</summary>
    internal const int Size = DriverOffset + DriverSize + TransportParameters.Size;

    public string Name { get; init; } = "";

    public string DllName { get; init; } = "";

    /// <summary>The <c>PD_*</c> bits.</summary>
    public uint Flags { get; init; }

    public uint OutputBufferLength { get; init; }

    public uint OutputBufferCount { get; init; }

    /// <summary>In milliseconds.</summary>
    public uint OutputBufferDelay { get; init; }

    public uint InteractiveDelay { get; init; }

    public uint Port { get; init; }

    public uint KeepAliveTimeout { get; init; }

    public TransportParameters Parameters { get; init; } = new();

    /// <summary>
    /// Reads the buffer of <c>WinStationPd</c>: a <c>VARDATA_WIRE</c> for the <c>PDCONFIG2</c> and a
    /// <c>PDPARAMSWIRE</c> for the union of the <c>PDPARAMS</c>, then both.
    /// </summary>
    public static TransportConfiguration Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, DriverOffset, "PDPARAMSWIRE");
        var driver = VariableData.Take(buffer, 0, "PDCONFIG2");
        Structure.Take(driver, DriverSize, "PDCONFIG2");
        var parameters = VariableData.Take(buffer, VariableData.Size + 4, "PDPARAMS");
        return new TransportConfiguration
        {
            Name = driver.Text(0, 33),
            DllName = driver.Text(72, 33),
            Flags = driver.U32(140),
            OutputBufferLength = driver.U32(144),
            OutputBufferCount = driver.U32(148),
            OutputBufferDelay = driver.U32(152),
            InteractiveDelay = driver.U32(156),
            Port = driver.U32(160),
            KeepAliveTimeout = driver.U32(164),
            Parameters = TransportParameters.DecodeUnion((TransportClass)buffer.U32(VariableData.Size), parameters),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        VariableData.Put(buffer, 0, DriverOffset, DriverSize);
        buffer.Put(4, (uint)Parameters.Class);
        VariableData.Put(buffer, 8, DriverOffset + DriverSize, TransportParameters.UnionSize);
        var driver = buffer.Slice(DriverOffset, DriverSize);
        driver.Put(0, Name, 33);
        driver.Put(68, (uint)Parameters.Class);
        driver.Put(72, DllName, 33);
        driver.Put(140, Flags);
        driver.Put(144, OutputBufferLength);
        driver.Put(148, OutputBufferCount);
        driver.Put(152, OutputBufferDelay);
        driver.Put(156, InteractiveDelay);
        driver.Put(160, Port);
        driver.Put(164, KeepAliveTimeout);
        Parameters.EncodeUnion(buffer.Slice(DriverOffset + DriverSize, TransportParameters.UnionSize));
        return bytes;
    }
}

/// <summary>The configuration of a WinStation: a comment, and what its users may do.</summary>
public sealed record WinStationConfiguration
{
    /// <summary><c>WINSTATIONCONFIG</c>.</summary>
    internal const int Size = 2664;

    /// <summary><c>WINSTATIONCONFIG2</c>, which ends with a <c>WINSTATIONCONFIG</c>.</summary>
    internal const int Size2 = 10472;

    /// <summary><c>WINSTACONFIGWIRE</c>.</summary>
    private const int WireSize = 134;

    internal const int WireBufferSize = WireSize + UserConfiguration.Size;

    public string Comment { get; init; } = "";

    public UserConfiguration User { get; init; } = new();

    /// <summary>Up to 4 characters that a manufacturer chose.</summary>
    public string OemId { get; init; } = "";

    /// <summary>
    /// Reads the <c>WINSTATIONCONFIG</c> of <c>RpcGetConfigData</c>, alone or at the end of a
    /// <c>WINSTATIONCONFIG2</c>, which the abstract data model of the protocol has instead.
    /// </summary>
    public static WinStationConfiguration DecodeStructure(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, Size, "WINSTATIONCONFIG");
        if (buffer.Length >= Size2)
        {
            buffer = buffer.Slice(Size2 - Size, Size);
        }

        return new WinStationConfiguration
        {
            Comment = buffer.Text(0, 61),
            User = UserConfiguration.Decode(buffer.Slice(124, UserConfiguration.Size)),
            OemId = ToText(buffer.Slice(2660, 4)),
        };
    }

    /// <summary>The <c>WINSTATIONCONFIG</c>.</summary>
    public byte[] EncodeStructure()
    {
        var bytes = new byte[Size];
        var buffer = bytes.AsSpan();
        buffer.Put(0, Comment, 61);
        User.Encode().CopyTo(buffer[124..]);
        PutOemId(buffer.Slice(2660, 4));
        return bytes;
    }

    /// <summary>
    /// Reads the buffer of <c>WinStationConfiguration</c>: a <c>WINSTACONFIGWIRE</c>, and the <c>USERCONFIG</c> that
    /// it points to.
    /// </summary>
    public static WinStationConfiguration Decode(ReadOnlySpan<byte> buffer)
    {
        Structure.Take(buffer, WireSize, "WINSTACONFIGWIRE");
        return new WinStationConfiguration
        {
            Comment = buffer.Text(0, 61),
            OemId = ToText(buffer.Slice(122, 4)),
            User = UserConfiguration.Decode(VariableData.Take(buffer, 126, "USERCONFIG")),
        };
    }

    public byte[] Encode()
    {
        var bytes = new byte[WireBufferSize];
        var buffer = bytes.AsSpan();
        buffer.Put(0, Comment, 61);
        PutOemId(buffer.Slice(122, 4));
        VariableData.Put(buffer, 126, WireSize, UserConfiguration.Size);
        VariableData.Put(buffer, 130, WireBufferSize, 0);
        User.Encode().CopyTo(buffer[WireSize..]);
        return bytes;
    }

    private static string ToText(ReadOnlySpan<byte> bytes)
    {
        var end = bytes.IndexOf((byte)0);
        return Encoding.Latin1.GetString(end < 0 ? bytes : bytes[..end]);
    }

    private void PutOemId(Span<byte> buffer)
    {
        if (OemId.Length > 4 || !Ascii.IsValid(OemId))
        {
            throw new InvalidOperationException("an OEM ID has up to 4 ASCII characters");
        }

        Encoding.ASCII.GetBytes(OemId, buffer);
    }
}
