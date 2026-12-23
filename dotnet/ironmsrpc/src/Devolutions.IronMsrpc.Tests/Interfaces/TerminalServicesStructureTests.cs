using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>The C structures of MS-TSTS 6.5, written by hand from their declarations.</summary>
public class TerminalServicesStructureTests
{
    private static readonly DateTime Time = new(2026, 9, 25, 12, 34, 56, DateTimeKind.Utc);

    [Fact]
    public void Clients()
    {
        var stub = new TerminalServicesStub().U32(0x1021);
        stub.Room("LAPTOP", 21).Room("EXAMPLE", 18).Room("alice", 21).Room("", 15);
        stub.Room(@"C:\work", 257).Room("app.exe", 257);
        stub.U32(77).Bytes(3).U32(2).Room("192.0.2.7", 31).U16(1920, 1080, 32, 2);
        stub.U32(0x409, 4, 1, 12).Room("ime", 33).Room(@"C:\client", 257).Room("license", 33).Room("modem", 41);
        stub.U32(26100, 9).U16(1, 2, 3, 4).Room("audio", 9);
        PutTimeZone(stub);
        stub.U32(5).Room("12345", 32).U32(6, 0x409);
        Assert.Equal(2296, stub.ToArray().Length);
        var client = stub.Check(b => SessionClient.Decode(b), c => c.Encode(), minimum: 1268);
        Assert.Equal(
            new SessionClient
            {
                Options = SessionClientOptions.TextOnly | SessionClientOptions.PromptForPassword
                    | SessionClientOptions.RestrictedLogon,
                ComputerName = "LAPTOP",
                Domain = "EXAMPLE",
                UserName = "alice",
                WorkingDirectory = @"C:\work",
                InitialProgram = "app.exe",
                SerialNumber = 77,
                EncryptionLevel = 3,
                AddressFamily = 2,
                Address = "192.0.2.7",
                HorizontalResolution = 1920,
                VerticalResolution = 1080,
                ColorDepth = 32,
                ProtocolType = 2,
                KeyboardLayout = 0x409,
                KeyboardType = 4,
                KeyboardSubType = 1,
                KeyboardFunctionKeys = 12,
                ImeFileName = "ime",
                ClientDirectory = @"C:\client",
                ClientLicense = "license",
                ClientModem = "modem",
                BuildNumber = 26100,
                HardwareId = 9,
                ProductId = 1,
                HostOutputBufferCount = 2,
                ClientOutputBufferCount = 3,
                OutputBufferLength = 4,
                AudioDriverName = "audio",
                TimeZone = new ClientTimeZone
                {
                    Bias = 300,
                    StandardName = "Standard",
                    StandardDate = new SystemTime { Month = 11, Day = 1, Hour = 2 },
                    DaylightName = "Daylight",
                    DaylightDate = new SystemTime { Month = 3, Day = 2, Hour = 2 },
                    DaylightBias = -60,
                },
                ClientSessionId = 5,
                DigitalProductId = "12345",
                PerformanceFlags = 6,
                ActiveInputLocale = 0x409,
            },
            client);

        static void PutTimeZone(TerminalServicesStub stub)
        {
            stub.U32(300).Room("Standard", 32).U16(0, 11, 0, 1, 2, 0, 0, 0).U32(0);
            stub.Room("Daylight", 32).U16(0, 3, 0, 2, 2, 0, 0, 0).U32(unchecked((uint)-60));
        }
    }

    [Fact]
    public void ProtocolStatuses()
    {
        var stub = PutStatus(new TerminalServicesStub());
        Assert.Equal(1012, stub.ToArray().Length);
        var status = stub.Check(b => ProtocolStatus.Decode(b), s => s.Encode(), minimum: 1012);
        Assert.Null(status.ExtendedCounters);
        Assert.Equal((5u, 14u), (status.Output.Bytes, status.Output.TransportErrors));
        Assert.Equal((105u, (ushort)2), (status.Input.Bytes, status.Input.ProtocolType));
        Assert.Equal([1, 2, 3, 4], status.Output.Specific);
        Assert.Equal([9, 9], status.CacheStatistics);
        Assert.Equal((7u, 8u), (status.AsyncSignal, status.AsyncSignalMask));

        // Base structure, then 64-bit integers, which are aligned.
        var bytes = stub.U64(10, 20).ToArray();
        Assert.Equal(1032, bytes.Length);
        status = ProtocolStatus.Decode(bytes);
        Assert.Equal([10, 20], status.ExtendedCounters!);
        Assert.Equal(bytes, status.Encode());

        // The length of a part is above its room.
        bytes[58] = 0x91;
        bytes[59] = 1;
        Assert.Throws<WireFormatException>(() => ProtocolStatus.Decode(bytes));
    }

    private static TerminalServicesStub PutStatus(TerminalServicesStub stub)
    {
        PutCounters(1);
        PutCounters(101);
        return stub.U16(2, 2).Bytes(9, 9).Zeros(78).U32(7, 8);

        void PutCounters(uint first)
        {
            stub.U32([.. Enumerable.Range(0, 14).Select(i => first + (uint)i)]);
            stub.U16(2, 4).Bytes(1, 2, 3, 4).Zeros(396);
        }
    }

    [Fact]
    public void Informations()
    {
        var stub = new TerminalServicesStub().U32(4).Room("RDP-Tcp#0", 33).U32(2);
        stub.Time(Time).Time(Time.AddHours(1)).Time(Time.AddHours(2)).Time(Time.AddHours(3));
        PutStatus(stub).Room("EXAMPLE", 18).Room("alice", 21).Time(Time.AddHours(4));
        Assert.Equal(1216, stub.ToArray().Length);
        var information = stub.Check(b => WinStationInformation.Decode(b), i => i.Encode());
        Assert.Equal(
            new WinStationInformation
            {
                State = SessionState.Disconnected,
                Name = "RDP-Tcp#0",
                SessionId = 2,
                ConnectTime = Time,
                DisconnectTime = Time.AddHours(1),
                LastInputTime = Time.AddHours(2),
                LogonTime = Time.AddHours(3),
                Status = information.Status,
                Domain = "EXAMPLE",
                UserName = "alice",
                CurrentTime = Time.AddHours(4),
            },
            information);
    }

    [Fact]
    public void Configurations()
    {
        var user = PutUser(new TerminalServicesStub());
        Assert.Equal(2536, user.ToArray().Length);
        var expected = User;
        Assert.Equal(expected, user.Check(b => UserConfiguration.Decode(b), u => u.Encode()));
        Assert.DoesNotContain("secret", expected.ToString(), StringComparison.Ordinal);

        // WINSTATIONCONFIG, as RpcGetConfigData has it.
        var stub = PutUser(new TerminalServicesStub().Room("a comment", 61)).Bytes("OEM1"u8.ToArray());
        Assert.Equal(2664, stub.ToArray().Length);
        var configuration = stub.Check(b => WinStationConfiguration.DecodeStructure(b), c => c.EncodeStructure());
        Assert.Equal(
            new WinStationConfiguration { Comment = "a comment", User = expected, OemId = "OEM1" }, configuration);
        Assert.DoesNotContain("secret", configuration.ToString(), StringComparison.Ordinal);

        // The same behind the drivers, in WINSTATIONCONFIG2: 8 + 10 * (168 + 568) + 300 + 140.
        byte[] whole = [.. new byte[7808], .. stub.ToArray()];
        Assert.Equal(configuration, WinStationConfiguration.DecodeStructure(whole));

        // WINSTACONFIGWIRE, as RpcWinStationQueryInformation has it, with the user behind it and no new fields.
        stub = new TerminalServicesStub().Room("a comment", 61).Bytes("OEM1"u8.ToArray()).U16(2536, 134, 0, 2670);
        stub.Bytes(user.ToArray());
        Assert.Equal(configuration, stub.Check(b => WinStationConfiguration.Decode(b), c => c.Encode()));
    }

    private static UserConfiguration User => new()
    {
        Options = UserConfigurationOptions.InheritAutoLogon | UserConfigurationOptions.DisablePortRedirection
            | UserConfigurationOptions.DisableLptRedirection | UserConfigurationOptions.InheritColorDepth
            | UserConfigurationOptions.DisablePlugAndPlayRedirection,
        ColorDepth = 5,
        UserName = "alice",
        Domain = "EXAMPLE",
        Password = "secret",
        WorkingDirectory = @"C:\work",
        InitialProgram = "app.exe",
        CallbackNumber = "555",
        Callback = CallbackPolicy.Fixed,
        Shadow = ShadowPolicy.ViewWithPermission,
        MaximumConnectionTime = 1,
        MaximumDisconnectionTime = 2,
        MaximumIdleTime = 3,
        KeyboardLayout = 0x409,
        MinimumEncryptionLevel = 2,
        NetWareLogonServer = "nw",
        PublishedName = "app",
        ProfilePath = @"\\server\profile",
        HomeDirectory = @"\\server\home",
        HomeDirectoryDrive = "H:",
    };

    private static TerminalServicesStub PutUser(TerminalServicesStub stub)
    {
        // The second word: fDisableLPT is bit 0, ColorDepth bits 5 to 7, fInheritColorDepth 8 and fDisablePNPRedir 11.
        stub.U32(0x8000_0001, 0x1 | (5 << 5) | 0x100 | 0x800);
        stub.Room("alice", 21).Room("EXAMPLE", 18).Room("secret", 15).Room(@"C:\work", 257).Room("app.exe", 257);
        stub.Room("555", 51).U32(2, 3, 1, 2, 3, 0x409).Bytes(2).Room("nw", 48).Room("app", 65);
        return stub.Room(@"\\server\profile", 257).Room(@"\\server\home", 257).Room("H:", 4);
    }

    [Fact]
    public void Drivers()
    {
        var stub = new TerminalServicesStub().Room("RDP 8.0", 33).Room("rdpwd", 33).Room("rdpwsx", 33).U32(0x36, 2048);
        stub.Room("cfg", 33).Room("RDP", 13);
        Assert.Equal(300, stub.ToArray().Length);
        Assert.Equal(
            new DriverConfiguration
            {
                Name = "RDP 8.0",
                DllName = "rdpwd",
                ServiceDllName = "rdpwsx",
                Flags = 0x36,
                InputBufferLength = 2048,
                ConfigurationDllName = "cfg",
                Prefix = "RDP",
            },
            stub.Check(b => DriverConfiguration.Decode(b), d => d.Encode()));

        stub = new TerminalServicesStub().U32(1).Room("modem", 33).Room("cdmodem", 33).U32(2);
        Assert.Equal(
            new ConnectionDriver { Class = 1, Name = "modem", DllName = "cdmodem", Flags = 2 },
            stub.Check(b => ConnectionDriver.Decode(b), d => d.Encode()));
    }

    [Fact]
    public void Transports()
    {
        var network = new TransportParameters
        {
            Class = TransportClass.Network,
            Network = new NetworkTransport(-1, "all", 4),
        };

        // PDPARAMSWIRE, then PDPARAMS with its class.
        var stub = new TerminalServicesStub().U32(2).U16(568, 8).U32(2);
        PutNetwork(stub);
        Assert.Equal(network, stub.Check(b => TransportParameters.Decode(b), p => p.Encode()));

        // The class of the wire structure may be the only one.
        stub = new TerminalServicesStub().U32(2).U16(564, 8);
        PutNetwork(stub);
        Assert.Equal(network, TransportParameters.Decode(stub.ToArray()));

        stub = new TerminalServicesStub().U32(3).U16(568, 8).U32(3).Room("COM1", 129).Room("modem", 129);
        stub.U32(9600, 1, 2, 8, 3, 0xF).Bytes(0x11, 0x13).U32(1, 2, 1, 4, 1);
        Assert.Equal(
            new TransportParameters
            {
                Class = TransportClass.Async,
                Async = new AsyncTransport
                {
                    DeviceName = "COM1",
                    ModemName = "modem",
                    BaudRate = 9600,
                    Parity = 1,
                    StopBits = 2,
                    ByteSize = 8,
                    Flags = 3,
                    FlowControlFlags = 0xF,
                    XonCharacter = 0x11,
                    XoffCharacter = 0x13,
                    FlowControl = 1,
                    HardwareReceive = 2,
                    HardwareTransmit = 1,
                    ConnectSignal = 4,
                    ConnectFlags = 1,
                },
            },
            stub.Check(b => TransportParameters.Decode(b), p => p.Encode()));

        // The frame of PDCONFIG2, that of the parameters, then both.
        stub = new TerminalServicesStub().U16(168, 12).U32(2).U16(564, 180);
        stub.Room("tcp", 33).U32(2).Room("tdtcp", 33).U32(0x4E, 530, 6, 100, 10, 3389, 5);
        PutNetwork(stub);

        // The buffer has room for the class of the parameters too, which is not in it.
        stub.U32(0);
        Assert.Equal(
            new TransportConfiguration
            {
                Name = "tcp",
                DllName = "tdtcp",
                Flags = 0x4E,
                OutputBufferLength = 530,
                OutputBufferCount = 6,
                OutputBufferDelay = 100,
                InteractiveDelay = 10,
                Port = 3389,
                KeepAliveTimeout = 5,
                Parameters = network,
            },
            stub.Check(b => TransportConfiguration.Decode(b), p => p.Encode(), minimum: 744));

        static void PutNetwork(TerminalServicesStub stub) =>
            stub.U32(uint.MaxValue).Room("all", 129).U32(4).Zeros(564 - 268);
    }

    [Fact]
    public void SmallStructures()
    {
        Assert.Equal(
            new WinStationCreateInformation(true, 5),
            new TerminalServicesStub().U32(1, 5).Check(b => WinStationCreateInformation.Decode(b), c => c.Encode()));
        Assert.Equal(
            new VideoMode(1920, 1080, 8),
            new TerminalServicesStub().U16(1920, 1080, 8).Check(b => VideoMode.Decode(b), v => v.Encode()));
        Assert.Equal(
            new LoadIndicator
            {
                RemainingSessions = 1,
                LoadFactor = LoadFactor.Processor,
                TotalSessions = 2,
                DisconnectedSessions = 3,
                IdleProcessorTime = 4,
                TotalProcessorTime = 5,
                RawSessions = 6,
            },
            new TerminalServicesStub().U32(1, 5, 2, 3).U64(4, 5).U32(6).Zeros(36)
                .Check(b => LoadIndicator.Decode(b), i => i.Encode()));
        Assert.Equal(
            new ShadowInformation
            {
                State = ShadowState.Shadowed,
                Policy = ShadowPolicy.ControlWithoutPermission,
                SessionId = 3,
                ProtocolType = 2,
            },
            new TerminalServicesStub().U32(2, 2, 3, 2).Check(b => ShadowInformation.Decode(b), s => s.Encode()));
        Assert.Equal(
            new ProductIds
            {
                ProductId = "a",
                ClientProductId = "b",
                OuterMostProductId = "c",
                SessionId = 1,
                ClientSessionId = 2,
                OuterMostSessionId = 3,
            },
            new TerminalServicesStub().Room("a", 32).Room("b", 32).Room("c", 32).U32(1, 2, 3)
                .Check(b => ProductIds.Decode(b), p => p.Encode()));
        Assert.Equal(
            new TraceSettings
            {
                FileName = "trace.log",
                ToDebugger = true,
                HasTimestamps = true,
                Classes = 7,
                Types = 8,
                Options = "x",
            },
            new TerminalServicesStub().Room("trace.log", 256).Bytes(1, 1).U32(7, 8).Room("x", 64)
                .Check(b => TraceSettings.Decode(b), t => t.Encode()));
    }

    /// <summary>A handle has the size of the server.</summary>
    [Fact]
    public void UserTokens()
    {
        var token = new UserTokenHandle(1, 2, 3);
        Assert.Equal(token, UserTokenHandle.Decode(new TerminalServicesStub().U32(1, 2, 3).ToArray()));
        Assert.Equal(new TerminalServicesStub().U64(1, 2, 3).ToArray(), token.Encode());
        Assert.Equal(token, UserTokenHandle.Decode(token.Encode()));
        Assert.Throws<WireFormatException>(() => UserTokenHandle.Decode(new byte[11]));
    }

    [Fact]
    public void Sessions()
    {
        var bytes = new TerminalServicesStub().U32(0).Room("Services", 33).U32(4).U32(65536)
            .Room("RDP-Tcp", 33).U32(6).ToArray();
        Assert.Equal(2 * 76, bytes.Length);
        WinStationSession[] sessions =
        [
            new() { Id = 0, Name = "Services", State = SessionState.Disconnected },
            new() { Id = 65536, Name = "RDP-Tcp", State = SessionState.Listen },
        ];
        Assert.Equal(bytes, WinStationSession.EncodeAll(sessions));
        Assert.Equal(sessions, WinStationSession.DecodeAll(bytes));
        Assert.Throws<WireFormatException>(() => WinStationSession.DecodeAll(bytes.AsSpan(0, 100)));
    }

    [Fact]
    public void RemoteAddresses()
    {
        // The port and the addresses are in network byte order.
        var stub = new TerminalServicesStub().U16(2).Align(4).Bytes(0xC3, 0x50).Align(4).Bytes(192, 0, 2, 7).Zeros(20);
        Assert.Equal(
            IPEndPoint.Parse("192.0.2.7:50000"),
            stub.Check(b => WinStationRemoteAddress.Decode(b), a => WinStationRemoteAddress.Encode(a)));
        stub = new TerminalServicesStub().U16(23).Align(4).Bytes(0xC3, 0x50).U32(0);
        stub.Bytes(0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7).U32(3);
        Assert.Equal(
            IPEndPoint.Parse("[fe80::7%3]:50000"),
            stub.Check(b => WinStationRemoteAddress.Decode(b), a => WinStationRemoteAddress.Encode(a)));
        Assert.Null(WinStationRemoteAddress.Decode(new byte[32]));
        Assert.Throws<WireFormatException>(() => WinStationRemoteAddress.Decode([9, .. new byte[31]]));
    }

    [Fact]
    public void ClientDatas()
    {
        var bytes = new TerminalServicesStub().U16(12, 4).Bytes("CLIP\0\0\0\0"u8.ToArray()).Bytes(1, 7, 8, 9).ToArray();
        var data = ClientData.Decode(bytes);
        Assert.Equal(("CLIP", true), (data.Name, data.IsUnicode));
        Assert.Equal([7, 8, 9], data.Data);
        Assert.Equal(bytes, data.Encode());
        for (var i = 0; i < bytes.Length; i++)
        {
            Assert.Throws<WireFormatException>(() => ClientData.Decode(bytes.AsSpan(0, i)));
        }

        Assert.Throws<InvalidOperationException>(() => new ClientData { Name = "TOO LONG" }.Encode());
    }

    [Fact]
    public void LicenseValidations()
    {
        var license = new LicenseValidation
        {
            CompanyName = "Example",
            ProductId = "A02",
            License = [1, 2, 3],
            HardwareId = [4, 5],
        };
        var bytes = license.Encode();
        Assert.Equal(16932, bytes.Length);
        var decoded = LicenseValidation.Decode(bytes);
        Assert.Equal(("Example", "A02"), (decoded.CompanyName, decoded.ProductId));
        Assert.Equal(license.License, decoded.License);
        Assert.Equal(license.HardwareId, decoded.HardwareId);
        bytes[16930] = 1;
        Assert.Throws<WireFormatException>(() => LicenseValidation.Decode(bytes));
        Assert.Throws<WireFormatException>(() => LicenseValidation.Decode(bytes.AsSpan(1)));
    }

    /// <summary>Texts go into errors nowhere: one of them may be a password.</summary>
    [Fact]
    public void RefusesLongTexts()
    {
        var error = Assert.Throws<ArgumentException>(
            () => new UserConfiguration { Password = "a password of more" }.Encode());
        Assert.DoesNotContain("password of", error.Message, StringComparison.Ordinal);
    }
}
