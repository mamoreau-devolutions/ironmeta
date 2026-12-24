using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>The stubs of the terminal services, written by hand from the IDL of MS-TSTS 6.</summary>
public class TerminalServicesMessageTests
{
    private static readonly DateTime Time = new(2026, 9, 25, 12, 34, 56, DateTimeKind.Utc);
    private static readonly Guid Id = new("00112233-4455-6677-8899-aabbccddeeff");
    private static readonly ContextHandle Handle = new(0, Id);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    /// <summary>The filters, and the enumeration at each level.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Enumerations(NdrSyntax syntax)
    {
        new TerminalServicesStub(syntax).Handle(Id).U32(4, 1)
            .Of(LocalSessionManager.FilterByState.Request).Check((Handle, 4, true));
        new TerminalServicesStub(syntax).Handle(Id).Handle(Id)
            .Of(LocalSessionManager.EnumAddFilter.Request).Check((Handle, Handle));
        new TerminalServicesStub(syntax).Handle(Id).Id(SessionTypeIds.RegularDesktop)
            .Of(LocalSessionManager.FilterBySessionType.Request).Check((Handle, SessionTypeIds.RegularDesktop));
        new TerminalServicesStub(syntax).Handle(Id).U32(3)
            .Of(LocalSessionManager.GetEnumResultEx.Request).Check((Handle, 3));

        Session[] sessions =
        [
            new() { Level = 1, Id = 0, Name = "Services", State = SessionState.Disconnected },
            new()
            {
                Level = 2,
                Id = 1,
                Name = "Console",
                State = SessionState.Active,
                IsFullDesktop = true,
                TypeId = SessionTypeIds.RegularDesktop,
            },
        ];
        var stub = new TerminalServicesStub(syntax).Pointers().Counts(2);
        stub.U32(1, 1, 0, 4).Room("Services", 33).Align(4);
        stub.U32(2, 2, 1, 0).Room("Console", 33).U32(0, 1).Id(SessionTypeIds.RegularDesktop);
        var response = stub.U32(2, 0).Of(LocalSessionManager.GetEnumResult.Response).Check((sessions, 2, 0));
        Assert.Equal(sessions, response.Sessions);

        // Level 3 has a pointer, which moves the arms of the union in NDR64.
        byte[] data = [1, 2, 3];
        sessions[1].Level = 3;
        sessions[1].ProtocolData = data;
        stub = new TerminalServicesStub(syntax).Pointers().Counts(2);
        stub.U32(1).Align64(8).U32(1).Align64(8).U32(0, 4).Room("Services", 33).Align64(8);
        stub.U32(3).Align64(8).U32(3).Align64(8).U32(1, 0).Room("Console", 33).U32(0, 1);
        stub.Id(SessionTypeIds.RegularDesktop);
        stub.U32(3).Pointers().Counts(3).Bytes(data).U32(2, 0);
        var extended = stub.Of(LocalSessionManager.GetEnumResultEx.Response).Check((sessions, 0));
        Assert.Equal(sessions[0], extended.Sessions![0]);
        Assert.Equal(data, extended.Sessions[1].ProtocolData);
        Assert.Equal(sessions[1], extended.Sessions[1] with { ProtocolData = data });

        // The interface has no such level, and the count is that of the array.
        Assert.Throws<ArgumentException>(
            () => LocalSessionManager.GetEnumResult.Response.Encode(syntax, (sessions, 2, 0)));
        stub = new TerminalServicesStub(syntax).Pointers().Counts(1).U32(9, 9).Zeros(100);
        Assert.Throws<WireFormatException>(
            () => LocalSessionManager.GetEnumResult.Response.Decode(syntax, stub.ToArray()));
        stub = new TerminalServicesStub(syntax).Pointers().Counts(1).U32(1, 2).Zeros(100);
        Assert.Throws<WireFormatException>(
            () => LocalSessionManager.GetEnumResult.Response.Decode(syntax, stub.ToArray()));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void SessionIds(NdrSyntax syntax)
    {
        new TerminalServicesStub(syntax).Enum(0).U32(0xFFFF)
            .Of(LocalSessionManager.GetSessionIds.Request).Check(((ushort)0, 0xFFFFu));
        var response = new TerminalServicesStub(syntax).Pointers().Counts(2).U32(1, 65536).U32(2, 0)
            .Of(LocalSessionManager.GetSessionIds.Response).Check(([1, 65536], 0));
        Assert.Equal([1, 65536], response.SessionIds!);
        var none = new TerminalServicesStub(syntax).Null().U32(0, 5)
            .Of(LocalSessionManager.GetSessionIds.Response).Check((null, 5));
        Assert.Equal((null, 5u), none);

        // A server that gives another count than that of the array.
        foreach (var count in new[] { 1u, 3u, uint.MaxValue })
        {
            var stub = new TerminalServicesStub(syntax).Pointers().Counts(2).U32(1, 65536).U32(count, 0).ToArray();
            Assert.Throws<WireFormatException>(() => LocalSessionManager.GetSessionIds.Response.Decode(syntax, stub));
        }

        // An array that is not there.
        var huge = new TerminalServicesStub(syntax).Pointers().Counts(0x7FFF_FFFF).U32(1, 0x7FFF_FFFF, 0).ToArray();
        Assert.ThrowsAny<WireFormatException>(() => LocalSessionManager.GetSessionIds.Response.Decode(syntax, huge));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Environments(NdrSyntax syntax)
    {
        ExecutionEnvironment[] environments =
        [
            new() { Level = 1, Id = 1, State = SessionState.Active, SessionName = "Console" },
            new()
            {
                Level = 2,
                Id = 2,
                State = SessionState.Disconnected,
                SessionName = "RDP-Tcp#0",
                SessionId = 3,
                HostName = "SERVER",
                UserName = "alice",
                Domain = "EXAMPLE",
                FarmName = "FARM",
            },
        ];
        var stub = new TerminalServicesStub(syntax).U32(2).Pointers().Counts(2);
        stub.U32(1, 1, 1, 0).Room("Console", 33).Align(4);
        stub.U32(2, 2, 2, 4).Room("RDP-Tcp#0", 33).U32(3).Room("SERVER", 33).Room("alice", 33);
        stub.Room("EXAMPLE", 33).Room("FARM", 33).U32(2, 0);
        var response = stub.Of(LocalSessionManager.GetAllSessions.Response).Check((2, environments, 0));
        Assert.Equal(environments, response.Environments);

        // At level 1 of the other method the texts are strings, each with room for 257 characters.
        var environment = environments[1] with { Level = 1, HostName = null, FarmName = "" };
        stub = new TerminalServicesStub(syntax).Pointers().Counts(1);
        stub.U32(1).Align64(8).U32(1).Align64(8).U32(2, 4, 3).Pointers().Null().Pointers(3);
        stub.String("RDP-Tcp#0", 257).String("alice", 257).String("EXAMPLE", 257).String("", 257).U32(1, 0);
        var extended = stub.Of(LocalSessionManager.GetAllSessionsEx.Response).Check(([environment], 0));
        Assert.Equal(environment, Assert.Single(extended.Environments!));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void ExtendedInformations(NdrSyntax syntax)
    {
        byte[] data = [7, 8];
        var information = new ExtendedSessionInformation
        {
            State = SessionState.Active,
            LockState = SessionLockState.Unlocked,
            Name = "Console",
            Domain = "EXAMPLE",
            UserName = "alice",
            ConnectTime = Time,
            DisconnectTime = null,
            LogonTime = Time.AddHours(1),
            LastInputTime = Time.AddHours(2),
            ProtocolData = data,
        };
        var stub = new TerminalServicesStub(syntax).U32(1).Align64(8).U32(1).Align64(8);
        stub.U32(0, 1).Room("Console", 33).Room("EXAMPLE", 18).Room("alice", 21);
        stub.Time(Time).U64(0).Time(Time.AddHours(1)).Time(Time.AddHours(2)).U32(2).Pointers();
        stub.Align64(8).Counts(2).Bytes(data).U32(0);
        var response = stub.Of(LocalSessionManager.GetSessionInformationEx.Response).Check((information, 0));
        Assert.Equal(data, response.Information.ProtocolData);
        Assert.Equal(information, response.Information with { ProtocolData = data });
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void SessionAnswers(NdrSyntax syntax)
    {
        new TerminalServicesStub(syntax).Pointers(1).String("alice").Pointers(1).String("EXAMPLE").U32(0)
            .Of(LocalSessionManager.GetUserName.Response).Check(("alice", "EXAMPLE", 0));
        new TerminalServicesStub(syntax).Time(Time).U64(0).Time(Time).U32(0)
            .Of(LocalSessionManager.GetTimes.Response).Check((Time, null, Time, 0));
        new TerminalServicesStub(syntax).U32(3, 1, 0)
            .Of(LocalSessionManager.GetLoggedOnCount.Response).Check((3, 1, 0));

        // The ID itself, without a pointer in front.
        new TerminalServicesStub(syntax).Id(Id).U32(0).Of(LocalSessionManager.GetActivityId.Response).Check((Id, 0));

        var request = new ConnectSessionRequest { Session = Handle, TargetSessionId = 2, Password = "pw" };
        var decoded = new TerminalServicesStub(syntax).Handle(Id).U32(2).String("pw")
            .Of(LocalSessionManager.Connect.Request).Check(request);
        Assert.Equal("pw", decoded.Password);
        Assert.DoesNotContain("pw", decoded.ToString(), StringComparison.Ordinal);
    }

    /// <summary>The array of both interfaces: the count follows it in one and is in front in the other.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Counters(NdrSyntax syntax)
    {
        SessionCounter[] counters =
        [
            new() { Id = SessionCounterId.TotalSessions, IsValid = true, Value = 7 },
            new() { Id = SessionCounterId.PendingSessions },
        ];
        Array(new TerminalServicesStub(syntax)).U32(2)
            .Of(LocalSessionManager.GetSessionCounters.Request).Check(counters);
        Array(new TerminalServicesStub(syntax)).U32(0)
            .Of(LocalSessionManager.GetSessionCounters.Response).Check((counters, 0));
        var request = Array(new TerminalServicesStub(syntax).Handle(Id).U32(2))
            .Of(WinStation.GetTermSrvCountersValue.Request).Check((Handle, counters));
        Assert.Equal(counters, request.Counters);
        Array(new TerminalServicesStub(syntax).U32(0)).Bytes(1)
            .Of(WinStation.GetTermSrvCountersValue.Response).Check((0, counters, true));

        // The structures are aligned as their 64-bit time.
        static TerminalServicesStub Array(TerminalServicesStub stub)
        {
            stub.Counts(2).Align(8).U32(1).Bytes(1).Align(4).U32(7).U64(0);
            return stub.U32(6).Bytes(0).Align(4).U32(0).U64(0);
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Notifications(NdrSyntax syntax)
    {
        new TerminalServicesStub(syntax).U32(1, 4, 5000)
            .Of(SessionNotification.WaitForSessionState.Request).Check((1, 4, 5000));
        new TerminalServicesStub(syntax).U32(uint.MaxValue, 0x408)
            .Of(SessionNotification.RegisterAsyncNotification.Request).Check((-1, 0x408));
        SessionChange[] changes =
        [
            new() { SessionId = 1, Events = SessionEvents.Logon },
            new() { SessionId = 2, Events = SessionEvents.Lock },
        ];
        var response = new TerminalServicesStub(syntax).Pointers().Counts(2).U32(1, 8, 2, 0x400).U32(2, 0)
            .Of(SessionNotification.WaitAsyncNotification.Response).Check((changes, 0));
        Assert.Equal(changes, response.Changes);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Connections(NdrSyntax syntax)
    {
        byte[] data = [1, 2, 3];
        new TerminalServicesStub(syntax).U32(2).Enum(1)
            .Of(RemoteConnectionManager.GetProtocolStatus.Request).Check((2, (ushort)1));
        new TerminalServicesStub(syntax).Pointers().Counts(3).Bytes(data).U32(3, 0)
            .Of(RemoteConnectionManager.GetConfigData.Response).Check((data, 0));
        new TerminalServicesStub(syntax).Pointers().Counts(3).Bytes(data).U32(3).Time(Time).U32(0)
            .Of(RemoteConnectionManager.GetSessionProtocolLastInputTime.Response).Check((data, Time, 0));
        new TerminalServicesStub(syntax).U32(1).Pointers().Counts(3).Bytes(data).U32(3, 0)
            .Of(RemoteConnectionManager.GetUserCertificates.Response).Check((1, data, 0));
        new TerminalServicesStub(syntax).U32(2).Enum(2).Pointers().Counts(3).Bytes(data).U32(3, 8192)
            .Of(RemoteConnectionManager.QuerySessionData.Request).Check((2, (ushort)2, data, 8192));
        new TerminalServicesStub(syntax).U32(2).Enum(1).Null().U32(0, 100)
            .Of(RemoteConnectionManager.QuerySessionData.Request).Check((2, (ushort)1, null, 100));
        new TerminalServicesStub(syntax).Counts(100, 0, 3).Bytes(data).U32(3, 4, 0)
            .Of(RemoteConnectionManager.QuerySessionData.Response).Check(
                (new ConformantVaryingArray<byte>(data, 100), 3, 4, 0));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Listeners(NdrSyntax syntax)
    {
        Listener[] listeners =
        [
            new() { Id = 65536, IsListening = true, Name = "RDP-Tcp" },
            new() { Level = 7 },
            new() { Id = 65537, Name = "Other" },
        ];

        // The level 7 has an empty arm.
        var stub = new TerminalServicesStub(syntax).Pointers().Counts(3);
        stub.U32(1, 1, 65536, 1).Room("RDP-Tcp", 33).Align(4).U32(7, 7).U32(1, 1, 65537, 0).Room("Other", 33);
        var response = stub.U32(3, 0).Of(RemoteConnectionManager.GetAllListeners.Response).Check((listeners, 0));
        Assert.Equal(listeners, response.Listeners);

        new TerminalServicesStub(syntax).String("RDP-Tcp")
            .Of(RemoteConnectionListener.OpenListener.Request).Check("RDP-Tcp");
        new TerminalServicesStub(syntax).U32(1, 0).Of(RemoteConnectionListener.IsListening.Response).Check((true, 0));
    }

    /// <summary>A name that fills its buffer has no NUL.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void FullBuffers(NdrSyntax syntax)
    {
        var name = new string('x', 33);
        var stub = new TerminalServicesStub(syntax).Pointers().Counts(1);
        stub.U32(1, 1, 65536, 1).Room(name, 33).Align(4).U32(1, 0);
        var response = RemoteConnectionManager.GetAllListeners.Response.Decode(syntax, stub.ToArray());
        Assert.Equal(name, Assert.Single(response.Listeners!).Name);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Addresses(NdrSyntax syntax)
    {
        new TerminalServicesStub(syntax).U16(2).U32(3).Of(VirtualIp.GetSessionIP.Request).Check(((ushort)2, 3));
        var expected = new SessionAddress
        {
            SessionId = 3,
            Address = IPAddress.Parse("192.0.2.50"),
            PrefixOrSubnetMask = 0x00FF_FFFF,
            PhysicalAddress = [2, 0, 0, 0, 0, 1],
            LeaseExpires = 4,
            T1 = 5,
            T2 = 6,
        };

        // TSVIPSession and, aligned as the 64-bit counts of its array in NDR64, TSVIPAddress.
        var stub = new TerminalServicesStub(syntax).U32(1, 3).Align64(8).U32(1);
        stub.U16(2).Align(4).U16(0).Align(4).Bytes(192, 0, 2, 50).Zeros(8);
        stub.U32(0x00FF_FFFF, 6).Counts(0, 6).Bytes(2, 0, 0, 0, 0, 1).U32(4, 5, 6).Align64(8).U32(0);
        var response = stub.Of(VirtualIp.GetSessionIP.Response).Check((expected, 0));
        Assert.Equal(expected.PhysicalAddress, response.Session.PhysicalAddress);
        Assert.Equal(expected, response.Session with { PhysicalAddress = expected.PhysicalAddress });
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Shadows(NdrSyntax syntax)
    {
        new TerminalServicesStub(syntax).U32(2).Enum(1).Enum(1).U32(8192)
            .Of(SessionEnvironment.Shadow2.Request).Check((2, (ushort)1, (ushort)1, 8192));
        var response = new TerminalServicesStub(syntax).Enum(0).String("<E/>", 8192).U32(0)
            .Of(SessionEnvironment.Shadow2.Response).Check(
                ((ushort)0, SessionEnvironment.ToInvitation("<E/>", 8192), 0));
        Assert.Equal(8192, response.Invitation.MaximumCount);
        new TerminalServicesStub(syntax).Handle(Id).U32(1).Pointers().Counts(3).Characters("AB\0")
            .U32(3, 2).Bytes(0x6A).U16(2)
            .Of(WinStation.Shadow.Request).Check((Handle, 1, "AB", 2, 0x6A, 2));
        new TerminalServicesStub(syntax).Handle(Id).U32(1).Null().U32(0, 2).Bytes(0x6A).U16(2)
            .Of(WinStation.Shadow.Request).Check((Handle, 1, null, 2, 0x6A, 2));
    }

    /// <summary>Those of <c>IcaApi</c> with buffers.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void WinStationBuffers(NdrSyntax syntax)
    {
        byte[] data = [1, 2, 3, 4];
        new TerminalServicesStub(syntax).Handle(Id).U32(9).Pointers().Counts(4).Bytes(data).U32(4, 5)
            .Of(WinStation.Enumerate.Request).Check((Handle, 9, data, 5));
        new TerminalServicesStub(syntax).U32(0, 9).Pointers().Counts(4).Bytes(data).U32(4, 5).Bytes(1)
            .Of(WinStation.Enumerate.Response).Check((0, 9, data, 5, true));
        new TerminalServicesStub(syntax).Handle(Id).U32(1, 8).Pointers().Counts(4).Bytes(data).U32(4)
            .Of(WinStation.QueryInformation.Request).Check((Handle, 1, 8, data));
        new TerminalServicesStub(syntax).U32(0).Pointers().Counts(4).Bytes(data).U32(4).Bytes(1)
            .Of(WinStation.QueryInformation.Response).Check((0, data, 4, true));
        new TerminalServicesStub(syntax).U32(0).Pointers().Counts(4).Bytes(data).Bytes(1)
            .Of(WinStation.SetInformation.Response).Check((0, data, true));
        new TerminalServicesStub(syntax).Handle(Id).Counts(4).Bytes(data).U32(4)
            .Of(WinStation.GetMachinePolicy.Request).Check((Handle, data));
        new TerminalServicesStub(syntax).Counts(4).Bytes(data).Bytes(1)
            .Of(WinStation.GetMachinePolicy.Response).Check((data, true));
        new TerminalServicesStub(syntax).Handle(Id).U32(7, 2).Counts(4).Bytes(data).U32(4)
            .Of(WinStation.ConnectCallback.Request).Check((Handle, 7, 2, data));
        new TerminalServicesStub(syntax).U32(0).Counts(4).Bytes(data).Bytes(1)
            .Of(WinStation.EnumerateProcesses.Response).Check((0, data, true));
        new TerminalServicesStub(syntax).Handle(Id).U32(1234).Time(Time).Pointers().Counts(4).Bytes(data).U32(4, 68)
            .Of(WinStation.GetProcessSid.Request).Check((Handle, 1234, Time, data, 68));
        new TerminalServicesStub(syntax).Handle(Id).U32(1234).Time(Time).Null().U32(0, 0)
            .Of(WinStation.GetProcessSid.Request).Check((Handle, 1234, Time, null, 0));
        new TerminalServicesStub(syntax).U32(0).Pointers().Counts(4).Bytes(data).U32(4).Bytes(1)
            .Of(WinStation.GetProcessSid.Response).Check((0, data, 4, true));

        // More than the ranges of the IDL.
        Assert.Throws<ArgumentException>(
            () => WinStation.QueryInformation.Request.Encode(syntax, (Handle, 1, 8, new byte[0x8001])));
        var stub = new TerminalServicesStub(syntax).Handle(Id).U32(1, 8).Pointers().Counts(0x8001)
            .Zeros(0x8001).U32(0x8001);
        Assert.Throws<WireFormatException>(() => WinStation.QueryInformation.Request.Decode(syntax, stub.ToArray()));
    }

    /// <summary>Those of <c>IcaApi</c> with texts, whose counts are in characters and have the NUL.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void WinStationTexts(NdrSyntax syntax)
    {
        new TerminalServicesStub(syntax).Handle(Id).Counts(3).Characters("AB\0").U32(3).Counts(2)
            .Characters("C\0").U32(2)
            .Of(WinStation.Rename.Request).Check((Handle, "AB", "C"));
        new TerminalServicesStub(syntax).Handle(Id).Counts(3).Characters("AB\0").U32(3)
            .Of(WinStation.LogonIdFromWinStationName.Request).Check((Handle, "AB"));
        var name = new ushort[33];
        name[0] = 'A';
        new TerminalServicesStub(syntax).Handle(Id).U32(1).Counts(33).Room("A", 33).U32(33)
            .Of(WinStation.WinStationNameFromLogonId.Request).Check((Handle, 1, name));
        new TerminalServicesStub(syntax).U32(0).Counts(33).Room("A", 33).Bytes(1)
            .Of(WinStation.WinStationNameFromLogonId.Response).Check((0, name, true));
        new TerminalServicesStub(syntax).Handle(Id).U32(4).Counts(4).Characters("tcp\0").U32(0)
            .Of(WinStation.GetLanAdapterName.Request).Check((Handle, "tcp", 0));
        new TerminalServicesStub(syntax).U32(0, 2).Pointers().Counts(2).Characters("A\0").Bytes(1)
            .Of(WinStation.GetLanAdapterName.Response).Check((0, ['A', 0], true));
        new TerminalServicesStub(syntax).Handle(Id).U32(1, 2).Counts(3).Characters("AB\0").U32(3)
            .Of(WinStation.CheckLoopBack.Request).Check((Handle, 1, 2, "AB"));
        new TerminalServicesStub(syntax).Handle(Id).String("AB", 65)
            .Of(WinStation.OpenSessionDirectory.Request).Check((Handle, "AB"));

        var message = new SendMessageRequest
        {
            Server = Handle,
            SessionId = 1,
            Title = "Hi",
            Message = "Yes",
            Style = 0x40,
            Timeout = 5,
            DoNotWait = true,
        };
        var stub = new TerminalServicesStub(syntax).Handle(Id).U32(1).Counts(3).Characters("Hi\0").U32(3);
        stub.Counts(4).Characters("Yes\0").U32(4, 0x40, 5).Bytes(1).Of(WinStation.SendMessage.Request).Check(message);

        var connect = new ConnectWinStationRequest
        {
            Server = Handle,
            TargetSessionId = 2,
            Password = "pw",
            Wait = true,
        };
        stub = new TerminalServicesStub(syntax).Handle(Id).U32(uint.MaxValue, uint.MaxValue, 2);
        var decoded = stub.Counts(3).Characters("pw\0").U32(3).Bytes(1).Of(WinStation.Connect.Request).Check(connect);
        Assert.DoesNotContain("pw", decoded.ToString(), StringComparison.Ordinal);
    }

    /// <summary>
    /// The older structure, whose name has its counts in bytes: 22 of 22 "characters", of which 11 are the name.
    /// </summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void LegacyProcesses(NdrSyntax syntax)
    {
        ServerProcess[] processes =
        [
            new() { Information = new ProcessInformation { ThreadCount = 4 } },
            new()
            {
                Information = new ProcessInformation
                {
                    ImageName = "notepad.exe",
                    ProcessId = 1234,
                    ParentProcessId = 5,
                    SessionId = 2,
                    StartTime = Time,
                    UserTime = TimeSpan.FromTicks(3),
                    KernelTime = TimeSpan.FromTicks(4),
                    BasePriority = 8,
                    ThreadCount = 7,
                    HandleCount = 9,
                    PeakVirtualSize = 10,
                    VirtualSize = 11,
                    PageFaultCount = 12,
                    PeakWorkingSetSize = 13,
                    WorkingSetSize = 14,
                    PoolQuotas = [15, 16, 17, 18],
                    PageFileUsage = 19,
                    PeakPageFileUsage = 20,
                    PrivatePageCount = 21,
                },
                UserSid = [1, 0, 0, 0, 0, 0, 0, 5],
            },
        ];
        var stub = new TerminalServicesStub(syntax).U32(0, 2).Pointers().Counts(2);
        stub.Pointers().U32(0).Null().Pointers().U32(8).Pointers();

        // The idle process has no name.
        stub.Align(8).U32(0, 4).U64(0, 0, 0, 0, 0, 0).U16(0, 0).Null().U32(0, 0, 0, 0, 0, 0);
        stub.Counts(0, 0).U32(0, 0, 0).Counts(0, 0, 0, 0, 0, 0, 0);
        stub.Align(8).U32(0, 7).U64(0, 0, 0).Time(Time).U64(3, 4).U16(22, 22).Pointers().U32(8, 1234, 5, 9, 2, 0);
        stub.Counts(10, 11).U32(12, 13, 14).Counts(15, 16, 17, 18, 19, 20, 21);
        stub.Counts(22, 0, 22).Room("notepad.exe", 22).Counts(8).Bytes(processes[1].UserSid!).Bytes(1);
        var response = stub.Of(WinStation.GetAllProcessesLegacy.Response).Check((0, processes, true));
        Assert.Null(response.Processes![0].Information!.ImageName);
        Assert.Equal("notepad.exe", response.Processes[1].Information!.ImageName);
        Assert.Equal(21u, response.Processes[1].Information!.PrivatePageCount);
        Assert.Equal(processes[1].UserSid, response.Processes[1].UserSid);
    }
}
