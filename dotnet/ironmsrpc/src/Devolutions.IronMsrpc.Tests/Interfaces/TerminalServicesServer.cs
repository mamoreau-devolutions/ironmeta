using System.Buffers.Binary;
using System.Net;
using System.Threading.Channels;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>A session of <see cref="TerminalServicesServer"/>.</summary>
internal sealed class ServedSession
{
    public int Id { get; init; }

    public string Name { get; set; } = "";

    public SessionState State { get; set; }

    public string UserName { get; init; } = "";

    public string Domain { get; init; } = "";

    public string Password { get; init; } = "";

    public Guid TypeId { get; init; } = SessionTypeIds.RegularDesktop;

    public SessionType Type { get; init; } = SessionType.RegularDesktop;

    public DateTime? ConnectTime { get; init; }

    public DateTime? LogonTime { get; init; }

    public DateTime? LastInputTime { get; init; }

    public bool IsLocked { get; set; }

    public bool DisallowsReconnect { get; set; }

    public IPEndPoint? RemoteAddress { get; init; }

    public string ComputerName { get; init; } = "";

    public WinStationConfiguration Configuration { get; set; } = new();

    public TransportParameters Transport { get; set; } = new()
    {
        Class = TransportClass.Network,
        Network = new NetworkTransport(0, "all", 0),
    };

    public ProtocolStatus Traffic { get; init; } = new()
    {
        Output = new ProtocolCounters { Bytes = 1000, ProtocolType = 2 },
        Input = new ProtocolCounters { Bytes = 20 },
        ExtendedCounters = [7, 8],
    };

    /// <summary>What clients had it do.</summary>
    public List<string> Log { get; } = [];
}

/// <summary>
/// The interfaces of the terminal services, over sessions, listeners and processes in memory. It answers as Windows
/// Server 2025 does, or, when it <see cref="IsOld"/>, as the document says.
/// </summary>
internal sealed class TerminalServicesServer
{
    public const uint NoSuchSession = 0x8007_1B6E;
    public const uint AccessDenied = 0xC000_0022;
    public const uint HAccessDenied = 0x8007_0005;
    public const uint InvalidHandle = 0x8007_0006;
    public const uint InvalidClass = 0xC000_0003;
    public const uint InvalidParameter = 0xC000_000D;
    public const uint BufferTooSmall = 0xC000_0023;
    public const uint NoMoreEntries = 0x8000_001A;
    public const uint WrongSize = 0xC000_00E8;
    public const uint NotFound = 0x8007_0002;
    public const uint UnknownListener = 0x8007_0490;
    public const uint NoToken = 0x8007_03F0;
    public const uint NoClient = 0x8007_1B9D;
    public const uint NotImplemented = 0x8000_4001;
    public const uint OldProcessList = 0xC000_0002;
    public const uint InvalidFunction = 0x8007_0001;
    public const uint HInvalidParameter = 0x8007_0057;
    public const uint NotSupported = 0x8007_0078;

    /// <summary>What Windows answers for the last input of a disconnected session.</summary>
    public const uint NotConnected = 0x8007_08CA;

    /// <summary>What Windows answers for the address of a session without a remote client: a fault.</summary>
    public const uint InvalidTag = 0x1C00_0006;

    public const uint NoCertificates = 0x8009_0302;

    /// <summary>What Windows answers for a success of <c>RpcLogoff</c>.</summary>
    private const uint LoggedOff = 0x1000_0000;

    public static readonly DateTime Now = new(2026, 9, 25, 12, 34, 56, DateTimeKind.Utc);
    public static readonly Guid Activity = new("6f1c7b5e-8f43-4d0a-9e51-2d3c4b5a6978");
    public static readonly byte[] Sid = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];

    private readonly Dictionary<Guid, object> _handles = [];

    public TerminalServicesServer()
    {
        SessionService = ServeSessions();
        EnumerationService = ServeEnumeration();
        NotificationService = ServeNotifications();
        ConnectionService = ServeConnections();
        ListenerService = ServeListeners();
        VirtualIpService = ServeVirtualIp();
        EnvironmentService = ServeEnvironment();
        WinStationService = ServeWinStations();
    }

    public List<ServedSession> Sessions { get; } =
    [
        new()
        {
            Id = 0,
            Name = "Services",
            State = SessionState.Disconnected,
            Type = SessionType.Services,
            TypeId = SessionTypeIds.Services,
        },
        new()
        {
            Id = 1,
            Name = "Console",
            State = SessionState.Active,
            UserName = "alice",
            Domain = "EXAMPLE",
            Password = "alice's",
            ConnectTime = Now.AddHours(-2),
            LogonTime = Now.AddHours(-1),
            LastInputTime = Now.AddMinutes(-3),
        },
        new()
        {
            Id = 2,
            Name = "RDP-Tcp#0",
            State = SessionState.Active,
            UserName = "bob",
            Domain = "EXAMPLE",
            Password = "bob's",
            ConnectTime = Now.AddHours(-1),
            LogonTime = Now.AddHours(-1),
            LastInputTime = Now,
            IsLocked = true,
            RemoteAddress = IPEndPoint.Parse("192.0.2.7:50000"),
            ComputerName = "LAPTOP",
        },
        new() { Id = 65536, Name = "RDP-Tcp", State = SessionState.Listen, Type = SessionType.Listener },
    ];

    public Dictionary<string, bool> Listeners { get; } =
        new(StringComparer.OrdinalIgnoreCase) { ["RDP-Tcp"] = true, ["Other"] = false };

    public List<ServerProcess> Processes { get; } =
    [
        new() { Information = new ProcessInformation() },
        new()
        {
            Information = new ProcessInformation
            {
                ProcessId = 1234,
                SessionId = 1,
                ImageName = "notepad.exe",
                StartTime = Now,
            },
            UserSid = Sid,
        },
    ];

    /// <summary>What <c>TermSrvNotification</c> and the waits of <c>IcaApi</c> answer.</summary>
    public Channel<SessionChange> Changes { get; } = Channel.CreateUnbounded<SessionChange>();

    /// <summary>What clients had the server do.</summary>
    public List<string> Log { get; } = [];

    public int OpenHandles => _handles.Count;

    /// <summary>
    /// Whether to be a server that has all of <c>IcaApi</c> that Windows dropped since, but only
    /// <c>RpcWinStationCloseServer</c> to close a handle.
    /// </summary>
    public bool IsOld { get; init; }

    public RpcService SessionService { get; }

    public RpcService EnumerationService { get; }

    public RpcService NotificationService { get; }

    public RpcService ConnectionService { get; }

    public RpcService ListenerService { get; }

    public RpcService VirtualIpService { get; }

    public RpcService EnvironmentService { get; }

    public RpcService WinStationService { get; }

    public ServedSession Session(int id) => Sessions.Single(s => s.Id == id);

    private ServedSession? Find(uint id) => Sessions.Find(s => s.Id == (int)id);

    private ContextHandle Open(object state)
    {
        var id = Guid.NewGuid();
        _handles.Add(id, state);
        return new ContextHandle(0, id);
    }

    private T? Get<T>(ContextHandle handle)
        where T : class => _handles.GetValueOrDefault(handle.Uuid) as T;

    private (ContextHandle Handle, uint Status) Close(ContextHandle handle) =>
        _handles.Remove(handle.Uuid) ? (default, 0) : (handle, InvalidHandle);

    private uint On(ContextHandle handle, Action<ServedSession> action)
    {
        if (Get<ServedSession>(handle) is not { } session)
        {
            return InvalidHandle;
        }

        action(session);
        return 0;
    }

    private void Disconnect(ServedSession session)
    {
        session.State = SessionState.Disconnected;
        Changes.Writer.TryWrite(new SessionChange { SessionId = session.Id, Events = SessionEvents.Disconnect });
        Changes.Writer.TryWrite(new SessionChange { SessionId = session.Id, Events = SessionEvents.Lock });
    }

    /// <summary>Gives <paramref name="session"/> the client of <paramref name="target"/>.</summary>
    private static uint TakeClient(ServedSession? session, ServedSession? target, string password)
    {
        if (session is null || target is null)
        {
            return NoSuchSession;
        }

        if (password.Length > 0 && password != session.Password)
        {
            return HAccessDenied;
        }

        if (target.State != SessionState.Active)
        {
            return NoClient;
        }

        (session.State, target.State) = (SessionState.Active, SessionState.Disconnected);
        return 0;
    }

    /// <summary>The answer to a box: <c>IDASYNC</c>, <c>IDTIMEOUT</c> since nobody is there, or <c>IDOK</c>.</summary>
    private static uint Answer(bool doNotWait, uint timeout) => doNotWait ? 32001u : timeout > 0 ? 32000u : 1;

    private SessionCounter Count(SessionCounter counter) => counter.Id switch
    {
        SessionCounterId.TotalSessions => new() { Id = counter.Id, IsValid = true, Value = (uint)Sessions.Count },
        SessionCounterId.CurrentActiveSessions => new()
        {
            Id = counter.Id,
            IsValid = true,
            Value = (uint)Sessions.Count(s => s.State == SessionState.Active),
        },
        _ => new() { Id = counter.Id },
    };

    private RpcService ServeSessions() => new RpcService(LocalSessionManager.SessionInterface)
        .Serve(LocalSessionManager.OpenSession, (_, id) =>
            Find((uint)id) is { } session ? (Open(session), 0) : (default, NotFound))
        .Serve(LocalSessionManager.CloseSession, (_, handle) => Close(handle))
        .Serve(LocalSessionManager.Connect, (_, request) =>
        {
            var status = TakeClient(
                Get<ServedSession>(request.Session), Find((uint)request.TargetSessionId), request.Password);
            return status == 0 ? 1 : status;
        })
        .Serve(LocalSessionManager.Disconnect, (_, handle) => On(handle, Disconnect))
        .Serve(LocalSessionManager.Logoff, (_, handle) =>
        {
            var status = On(handle, s => Sessions.Remove(s));
            return status == 0 ? LoggedOff : status;
        })
        .Serve(LocalSessionManager.GetUserName, (_, handle) =>
        {
            var session = Get<ServedSession>(handle);
            return session is null ? (null, null, InvalidHandle)
                : session.UserName.Length == 0 ? (null, null, NoToken)
                : (session.UserName, session.Domain, 0u);
        })
        .Serve(LocalSessionManager.GetTerminalName, (_, handle) =>
        {
            var session = Get<ServedSession>(handle);
            return (session?.Name, session is null ? InvalidHandle : 0);
        })
        .Serve(LocalSessionManager.GetState, (_, handle) => ((int)Get<ServedSession>(handle)!.State, 0u))
        .Serve(LocalSessionManager.IsSessionDesktopLocked, (_, handle) => Get<ServedSession>(handle)!.IsLocked ? 0u : 1)
        .Serve(LocalSessionManager.ShowMessageBox, (_, request) =>
        {
            var status = On(request.Session, s => s.Log.Add($"{request.Title}: {request.Message}"));
            return (Answer(request.DoNotWait, request.Timeout), status);
        })
        .Serve(LocalSessionManager.GetTimes, (_, handle) =>
        {
            var session = Get<ServedSession>(handle);
            return (session?.ConnectTime, null, session?.LogonTime, session is null ? InvalidHandle : 0);
        })
        .Serve(LocalSessionManager.GetSessionCounters, (_, counters) => ([.. counters.Select(Count)], 0u))
        .Serve(LocalSessionManager.GetSessionInformation, (_, id) => Find((uint)id) is { } session
            ? (
                new SessionInformation
                {
                    UserName = session.UserName,
                    Domain = session.Domain,
                    State = session.State,
                    IsDesktopLocked = session.IsLocked,
                    ConnectTime = session.ConnectTime,
                    LogonTime = session.LogonTime,
                },
                0)
            : (new SessionInformation(), NoSuchSession))
        .Serve(LocalSessionManager.GetLoggedOnCount, (_, _) =>
            ((uint)Sessions.Count(s => s.UserName.Length > 0), 0u, 0u))
        .Serve(LocalSessionManager.GetSessionType, (_, id) =>
            Find((uint)id) is { } session ? ((uint)session.Type, 0u) : (0u, NoSuchSession))
        .Serve(LocalSessionManager.GetSessionInformationEx, (_, request) =>
            Find((uint)request.SessionId) is { } session && request.Level == 1
                ? (new ExtendedSessionInformation
                {
                    State = session.State,
                    LockState = session.IsLocked ? SessionLockState.Locked : SessionLockState.Unlocked,
                    Name = session.Name,
                    Domain = session.Domain,
                    UserName = session.UserName,
                    ConnectTime = session.ConnectTime,
                    LogonTime = session.LogonTime,
                    LastInputTime = session.LastInputTime,
                    ProtocolData = session.Traffic.Encode(),
                }, 0)
                : (new ExtendedSessionInformation(), NoSuchSession))
        .Serve(LocalSessionManager.GetActivityId, (_, handle) =>
            Get<ServedSession>(handle) is null ? (default, InvalidHandle) : (Activity, 0u));

    private RpcService ServeEnumeration() => new RpcService(LocalSessionManager.EnumerationInterface)
        .Serve(LocalSessionManager.OpenEnum, (_, _) => (Open(new List<Predicate<ServedSession>>()), 0u))
        .Serve(LocalSessionManager.CloseEnum, (_, handle) => Close(handle))
        .Serve(LocalSessionManager.FilterByState, (_, request) =>
            AddFilter(
                request.Handle,
                s => request.State == (int)SessionState.Listen
                    || (s.State == (SessionState)request.State != request.Invert)))
        .Serve(LocalSessionManager.FilterByCallersName, (_, handle) => AddFilter(handle, s => s.UserName == "alice"))
        .Serve(LocalSessionManager.FilterBySessionType, (_, request) =>
            AddFilter(request.Handle, s => s.TypeId == request.TypeId))
        .Serve(LocalSessionManager.EnumAddFilter, (_, request) =>
            Get<List<Predicate<ServedSession>>>(request.Filter) is { } filters
                ? AddFilter(request.Handle, s => filters.TrueForAll(f => f(s)))
                : InvalidHandle)
        .Serve(LocalSessionManager.GetEnumResult, (_, request) =>
        {
            var sessions = Enumerate(request.Handle, Math.Min(request.Level, 2));
            return (sessions, (uint)(sessions?.Length ?? 0), sessions is null ? InvalidHandle : 0);
        })
        .Serve(LocalSessionManager.GetEnumResultEx, (_, request) =>
        {
            var sessions = Enumerate(request.Handle, Math.Min(request.Level, 3));
            return (sessions, sessions is null ? InvalidHandle : 0);
        })
        .Serve(LocalSessionManager.GetSessionIds, (_, request) =>
            !IsOld ? (null, NotImplemented)
            : request.Filter == 0 ? ([.. Sessions.Select(s => s.Id).Take((int)request.MaximumCount)], 0u)
            : (null, HInvalidParameter))
        .Serve(LocalSessionManager.GetAllSessions, (_, level) => IsOld && level > 1
            ? (1u, null, InvalidParameter)
            : (level, [.. Sessions.Select(s => Environment(s, level))], 0u))
        .Serve(LocalSessionManager.GetAllSessionsEx, (_, level) => level == 1
            ? ([.. Sessions.Select(s => Environment(s, 1))], 0u)
            : (null, InvalidParameter));

    private uint AddFilter(ContextHandle handle, Predicate<ServedSession> filter)
    {
        var filters = Get<List<Predicate<ServedSession>>>(handle);
        filters?.Add(filter);
        return filters is null ? InvalidHandle : 0;
    }

    private Session[]? Enumerate(ContextHandle handle, uint level) =>
        Get<List<Predicate<ServedSession>>>(handle) is { } filters
            ?
            [
                // Never the listeners, nor the type of a session.
                .. Sessions.Where(s => s.State != SessionState.Listen && filters.TrueForAll(f => f(s)))
                    .Select(s => new Session
                {
                    Level = level,
                    Id = s.Id,
                    Name = s.Name,
                    State = s.State,
                    IsFullDesktop = true,
                    ProtocolData = s.Traffic.Encode(),
                }),
            ]
            : null;

    private static ExecutionEnvironment Environment(ServedSession session, uint level) => new()
    {
        Level = level,
        Id = session.Id,
        SessionId = session.Id,
        State = session.State,
        SessionName = session.Name,
        UserName = session.UserName.Length > 0 ? session.UserName : null,
        Domain = session.Domain,
    };

    private RpcService ServeNotifications() => new RpcService(SessionNotification.Interface)
        .Serve(SessionNotification.WaitForSessionState, async (_, request, cancellationToken) =>
        {
            var deadline = DateTime.UtcNow.AddMilliseconds(request.Timeout);
            while (Session(request.SessionId).State != (SessionState)request.State)
            {
                if (DateTime.UtcNow >= deadline)
                {
                    return SessionNotification.WaitTimeout;
                }

                await Task.Delay(5, cancellationToken);
            }

            return 0;
        })
        .Serve(SessionNotification.RegisterAsyncNotification, (_, request) =>
            request.SessionId == -1 || Find((uint)request.SessionId) is not null
                ? (Open((SessionEvents)request.Events), 0)
                : (default, NoSuchSession))
        .Serve(SessionNotification.WaitAsyncNotification, async (_, handle, cancellationToken) =>
            _handles.TryGetValue(handle.Uuid, out var state) && state is SessionEvents events
                ? ([await NextAsync(events, cancellationToken)], 0u)
                : (null, InvalidHandle))
        .Serve(SessionNotification.UnRegisterAsyncNotification, (_, handle) => Close(handle));

    private async Task<SessionChange> NextAsync(SessionEvents events, CancellationToken cancellationToken)
    {
        while (true)
        {
            var change = await Changes.Reader.ReadAsync(cancellationToken);
            if ((change.Events & events) != 0)
            {
                return change;
            }
        }
    }

    private RpcService ServeConnections() => new RpcService(RemoteConnectionManager.Interface)
        .Serve(RemoteConnectionManager.GetClientData, (_, id) =>
        {
            var data = Find(id) is { } session ? Client(session).Encode() : null;
            return (data, (uint)(data?.Length ?? 0), data is null ? NoSuchSession : 0);
        })
        .Serve(RemoteConnectionManager.GetConfigData, (_, id) =>
            Find(id) is { } session ? (session.Configuration.EncodeStructure(), 0) : (null, NoSuchSession))
        .Serve(RemoteConnectionManager.GetProtocolStatus, (_, request) =>
            Find(request.SessionId) is { } session
                ? (Traffic(session, request.InformationType), 0)
                : (null, NoSuchSession))
        .Serve(RemoteConnectionManager.GetLastInputTime, (_, id) =>
            Find(id) switch
            {
                null => (null, NoSuchSession),
                { State: SessionState.Disconnected } => (null, NotConnected),
                var session => (session.LastInputTime, 0),
            })
        .Serve(RemoteConnectionManager.GetRemoteAddress, (_, id) =>
            Find(id)?.RemoteAddress is { } address
                ? (address, 0u)
                : throw RpcException.Fault("RpcGetRemoteAddress", InvalidTag))
        .Serve(RemoteConnectionManager.GetAllListeners, (_, level) => level == 1
            ?
            (
                [
                    .. Listeners.Select((l, i) =>
                        new Listener { Id = 65536 + i, Name = l.Key, IsListening = l.Value }),
                ],
                0u)
            : (null, InvalidParameter))
        .Serve(RemoteConnectionManager.GetSessionProtocolLastInputTime, (_, request) =>
            Find(request.SessionId) is { } session
                ? (Traffic(session, request.InformationType), session.LastInputTime, 0)
                : (null, null, NoSuchSession))
        .Serve(RemoteConnectionManager.GetUserCertificates, (_, id) =>
            Find(id) is null ? (0, null, NoSuchSession)
            : IsOld ? (1u, [0x30, 0], 0u)
            : (0, null, NoCertificates))
        .Serve(RemoteConnectionManager.QuerySessionData, (_, request) =>
        {
            var data = Find(request.SessionId) is null ? null : request.Type switch
            {
                (ushort)SessionDataType.DriverConfiguration => Driver.Encode(),
                (ushort)SessionDataType.DeviceId => new byte[2],
                (ushort)SessionDataType.VirtualChannel when IsOld => request.Input,
                _ => null,
            };
            data ??= [];
            var status = data.Length > 0 ? 0
                : request.Type == (ushort)SessionDataType.License ? HInvalidParameter
                : NotImplemented;
            var length = (uint)data.Length;
            return (new ConformantVaryingArray<byte>(data, request.MaximumLength), length, length, status);
        });

    private static DriverConfiguration Driver => new()
    {
        Name = "RDP 8.0",
        DllName = "rdpwd",
        Prefix = "RDP",
        InputBufferLength = 2048,
    };

    private static SessionClient Client(ServedSession session) => new()
    {
        ComputerName = session.ComputerName,
        UserName = session.UserName,
        Domain = session.Domain,
        ProtocolType = 2,
        TimeZone = new ClientTimeZone { Bias = 300, StandardName = "Eastern Standard Time" },
    };

    private static byte[] Traffic(ServedSession session, ushort type) =>
        (type == 1 ? session.Traffic : session.Traffic with { ExtendedCounters = null }).Encode();

    private RpcService ServeListeners() => new RpcService(RemoteConnectionListener.Interface)
        .Serve(RemoteConnectionListener.OpenListener, (_, name) =>
            Listeners.ContainsKey(name) ? (Open(name), 0) : (default, UnknownListener))

        // As Windows does.
        .Serve(RemoteConnectionListener.CloseListener, (_, handle) => (Close(handle).Handle, 0x8000_4001u))
        .Serve(RemoteConnectionListener.StopListener, (_, handle) => Listen(handle, false))
        .Serve(RemoteConnectionListener.StartListener, (_, handle) => Listen(handle, true))
        .Serve(RemoteConnectionListener.IsListening, (_, handle) =>
            Get<string>(handle) is { } name ? (Listeners[name], 0) : (false, InvalidHandle));

    private uint Listen(ContextHandle handle, bool value)
    {
        if (Get<string>(handle) is not { } name)
        {
            return InvalidHandle;
        }

        Listeners[name] = value;
        return 0;
    }

    private RpcService ServeVirtualIp() => new RpcService(VirtualIp.Interface)
        .Serve(VirtualIp.GetSessionIP, (_, request) => request.Family == 2 && Find(request.SessionId) is not null
            ? (new SessionAddress
            {
                SessionId = request.SessionId,
                Address = IPAddress.Parse("192.0.2.50"),
                PrefixOrSubnetMask = 0x00FF_FFFF,
                PhysicalAddress = [2, 0, 0, 0, 0, 1],
            }, 0)
            : (new SessionAddress(), NoSuchSession));

    private RpcService ServeEnvironment() => new RpcService(SessionEnvironment.Interface)
        .Serve(SessionEnvironment.Shadow2, (_, request) =>
        {
            var session = Find(request.SessionId);
            var response = session?.IsLocked == true ? ShadowResponse.Decline : ShadowResponse.Allow;
            var text = response == ShadowResponse.Allow ? $"<E C=\"{request.Control}{request.Permission}\"/>" : "";
            return (
                (ushort)response,
                SessionEnvironment.ToInvitation(text, request.MaximumInvitation),
                session is null ? NoSuchSession : 0);
        });

    private (uint Status, bool IsOk) Station(ContextHandle server, uint id, Action<ServedSession> action)
    {
        if (Get<string>(server) is null)
        {
            return (InvalidHandle, false);
        }

        if (Find(id) is not { } session)
        {
            return (NoSuchSession, false);
        }

        action(session);
        return (0, true);
    }

    private (uint Status, bool IsOk) Act(string what)
    {
        Log.Add(what);
        return (0, true);
    }

    /// <summary>What Windows dropped: false with the status 0.</summary>
    private (uint Status, bool IsOk) Dropped(Func<(uint Status, bool IsOk)> old) => IsOld ? old() : (0, false);

    private RpcService ServeWinStations()
    {
        var service = new RpcService(WinStation.Interface)
            .Serve(WinStation.OpenServer, (_, _) => (0u, Open("server"), true))
            .Serve(WinStation.CloseServer, (_, handle) => (Close(handle).Status, true))
            .Serve(WinStation.ServerPing, (_, handle) => Dropped(() => (0, Get<string>(handle) is not null)))
            .Serve(WinStation.Enumerate, (_, request) =>
            {
                // Two at a time, whatever the client asks for.
                var next = Sessions.Skip((int)request.Index).Take(2).Select(s =>
                    new WinStationSession { Id = s.Id, Name = s.Name, State = s.State }).ToList();
                return next.Count == 0
                    ? (NoMoreEntries, request.Count, request.Buffer, request.Index, true)
                    : (0u, (uint)next.Count, WinStationSession.EncodeAll(next), request.Index + (uint)next.Count, true);
            })
            .Serve(WinStation.Rename, (_, request) =>
            {
                if (Sessions.Find(s => s.Name == request.OldName) is not { } session)
                {
                    return (NoSuchSession, false);
                }

                session.Name = request.NewName;
                return (0, true);
            })
            .Serve(WinStation.QueryInformation, (_, request) =>
            {
                var room = request.Buffer ?? [];
                if (Find(request.SessionId == uint.MaxValue ? 1 : request.SessionId) is not { } session)
                {
                    return (NoSuchSession, room, 0, false);
                }

                var infoClass = (WinStationClass)request.Class;
                if (!IsOld && Refusal(session, infoClass) is { } refusal)
                {
                    return (refusal, room, 0, false);
                }

                var answer = Query(session, infoClass, room);
                if (answer is null)
                {
                    return (InvalidClass, room, 0, false);
                }

                if (!IsOld && answer.Length > 0 && answer.Length != room.Length)
                {
                    return (WrongSize, room, 0, false);
                }

                if (answer.Length > room.Length)
                {
                    return (BufferTooSmall, room, (uint)answer.Length, false);
                }

                answer.CopyTo(room, 0);
                return (0u, room, (uint)answer.Length, true);
            })
            .Serve(WinStation.SetInformation, (_, request) =>
            {
                var isKnown = Find(request.SessionId) is { } session
                    && Set(session, (WinStationClass)request.Class, request.Buffer!);
                return (isKnown ? 0 : InvalidClass, request.Buffer, isKnown);
            })
            .Serve(WinStation.SendMessage, (_, request) =>
            {
                var (status, isOk) = Station(
                    request.Server, request.SessionId, s => s.Log.Add($"{request.Title}: {request.Message}"));
                return (status, Answer(request.DoNotWait, request.Timeout), isOk);
            })
            .Serve(WinStation.LogonIdFromWinStationName, (_, request) =>
                Sessions.Find(s => s.Name == request.Name) is { } session
                    ? (0u, (uint)session.Id, true)
                    : (NoSuchSession, 0, false))
            .Serve(WinStation.WinStationNameFromLogonId, (_, request) =>
            {
                if (request.Room.Length < 33 || Find(request.SessionId) is not { } session)
                {
                    return (request.Room.Length < 33 ? InvalidParameter : NoSuchSession, request.Room, false);
                }

                session.Name.ToCharArray().Select(c => (ushort)c).ToArray().CopyTo(request.Room, 0);
                return (0, request.Room, true);
            })
            .Serve(WinStation.Connect, (_, request) =>
            {
                // The client goes from the target to the session to connect, against the text of the document.
                var status = request.ClientSessionId == request.ConnectSessionId
                    ? TakeClient(Find(request.ConnectSessionId), Find(request.TargetSessionId), request.Password)
                    : NoClient;
                return (status, status == 0);
            })
            .Serve(WinStation.Disconnect, (_, r) => Station(r.Server, r.SessionId, Disconnect))
            .Serve(WinStation.Reset, (_, r) => Station(r.Server, r.SessionId, s => Sessions.Remove(s)))
            .Serve(WinStation.ShutdownSystem, (_, r) => Act($"shutdown {(ShutdownActions)r.Flags}"))
            .Serve(WinStation.WaitSystemEvent, async (_, request, cancellationToken) =>
            {
                if (request.Events == 0)
                {
                    return (0u, 0u, true);
                }

                var change = await NextAsync(SessionEvents.All, cancellationToken);
                var happened = change.Events switch
                {
                    SessionEvents.Logon => SystemEvents.Logon,
                    SessionEvents.Disconnect => SystemEvents.Disconnect | SystemEvents.StateChange,
                    _ => SystemEvents.StateChange,
                };
                return (0u, (uint)happened, true);
            })
            .Serve(WinStation.Shadow, (_, r) => Dropped(() => Station(
                r.Server,
                r.TargetSessionId,
                s => s.Log.Add($"shadow from {r.SessionId} {r.TargetServer} {r.HotKey} {r.Modifiers}"))))
            .Serve(WinStation.BreakPoint, (_, r) => Act($"break {(int)r.SessionId} {r.Kernel}"))
            .Serve(WinStation.ReadRegistry, (_, _) => Dropped(() => Act("registry")))
            .Serve(WinStation.OldEnumerateProcesses, (_, r) => (OldProcessList, new byte[r.Length], false))
            .Serve(WinStation.EnumerateProcesses, (_, r) =>
                (IsOld ? 0 : OldProcessList, new byte[r.Length], IsOld))
            .Serve(WinStation.TerminateProcess, (_, r) =>
                Processes.RemoveAll(p => p.Information!.ProcessId == r.ProcessId && r.ProcessId != 0) > 0
                    ? (0u, true)
                    : (InvalidParameter, false))
            .Serve(WinStation.GetAllProcessesLegacy, (_, r) =>
                r.Level == 0 ? (0u, [.. Processes], true) : (InvalidParameter, null, false))
            .Serve(WinStation.GetAllProcesses, (_, r) => (0u, (uint)Processes.Count, [.. Processes], true))
            .Serve(WinStation.GetProcessSid, (_, r) => SidOf(r.ProcessId, r.StartTime, r.Room))
            .Serve(WinStation.GetTermSrvCountersValue, (_, r) => (0u, [.. r.Counters.Select(Count)], true))
            .Serve(WinStation.ReInitializeSecurity, (_, _) => Dropped(() => Act("security")))
            .Serve(WinStation.GetLanAdapterName, (_, r) =>
                !IsOld ? (0, null, false)
                : r.Protocol == "tcp" ? (0u, [.. "All adapters\0".Select(c => (ushort)c)], true)
                : (InvalidParameter, null, false))
            .Serve(WinStation.UpdateSettings, (_, r) => Dropped(() => Act($"settings {r.Class}")))
            .Serve(WinStation.ShadowStop, (_, r) =>
                Dropped(() => Station(r.Server, r.SessionId, s => s.Log.Add("shadow stop"))))
            .Serve(WinStation.IsHelpAssistantSession, (_, r) =>
                (Find(r.SessionId) is null ? NoSuchSession : 0, r.SessionId == 2))
            .Serve(WinStation.GetMachinePolicy, (_, r) => (r.Room, IsOld))
            .Serve(WinStation.CheckLoopBack, (_, r) => r.TargetServer switch
            {
                "loop" => (AccessDenied, true),
                "error" => (0xC00A_002B, true),
                _ => (0u, false),
            })
            .Serve(WinStation.ConnectCallback, (_, r) =>
                Act($"callback {r.AddressType} {Convert.ToHexString(r.Address)}"))
            .Serve(WinStation.OpenSessionDirectory, (_, r) => Act($"directory {r.Name}"));

        return service.Serve(WinStation.CloseServerEx, (_, handle) =>
        {
            if (IsOld)
            {
                throw RpcException.Fault("opnum 60", RpcStatus.NcaSOpRngError);
            }

            var (closed, status) = Close(handle);
            return (closed, status, status == 0);
        });
    }

    private (uint Status, byte[]? Sid, uint NeededLength, bool IsOk) SidOf(uint id, DateTime? startTime, byte[]? room)
    {
        var process = Processes.Find(
            p => p.Information!.ProcessId == id && p.Information.StartTime == startTime);
        if (process is null)
        {
            return (AccessDenied, room, 0, false);
        }

        var sid = process.UserSid!;
        if (sid.Length > (room?.Length ?? 0))
        {
            return (0x8007_007A, room, (uint)sid.Length, false);
        }

        sid.CopyTo(room!, 0);
        return (0, room, (uint)sid.Length, true);
    }

    /// <summary>The failure of a class that Windows Server 2025 does not answer, whatever the buffer.</summary>
    private static uint? Refusal(ServedSession session, WinStationClass infoClass) => (uint)infoClass switch
    {
        0 or 5 or (>= 9 and <= 13) or (>= 15 and <= 19) or (>= 21 and <= 24) or 26 or 27 => InvalidFunction,
        (>= 30 and <= 36) or 38 or 43 => InvalidFunction,
        14 or 37 => HAccessDenied,
        7 or 20 or 41 => NotSupported,
        29 when session.RemoteAddress is null => HInvalidParameter,
        _ => null,
    };

    private static byte[] Without(byte[] answer, int position)
    {
        answer.AsSpan(position, sizeof(ushort)).Clear();
        return answer;
    }

    private byte[]? Query(ServedSession session, WinStationClass infoClass, byte[] request) => infoClass switch
    {
        WinStationClass.CreateData => new WinStationCreateInformation(true, 5).Encode(),
        WinStationClass.Configuration => session.Configuration.Encode(),

        // The size of the parameters is 0, at 4 in the one and at 8 in the other.
        WinStationClass.TransportParameters when !IsOld => Without(
            new TransportParameters { Class = TransportClass.None }.Encode(), 4),
        WinStationClass.Transport when !IsOld => Without(new TransportConfiguration { Flags = 2 }.Encode(), 8),
        WinStationClass.TransportParameters =>
            TransportParameters.Decode(request).Class == session.Transport.Class ? session.Transport.Encode() : null,
        WinStationClass.Driver => VariableData.Wrap(Driver.Encode()),
        WinStationClass.Transport =>
            new TransportConfiguration { Name = "tcp", Port = 3389, Parameters = session.Transport }.Encode(),
        WinStationClass.Client => VariableData.Wrap(Client(session).Encode()),
        WinStationClass.Information => VariableData.Wrap(new WinStationInformation
        {
            State = session.State,
            Name = session.Name,
            SessionId = session.Id,
            ConnectTime = session.ConnectTime,
            LogonTime = session.LogonTime,
            LastInputTime = session.LastInputTime,
            Domain = session.Domain,
            UserName = session.UserName,
            CurrentTime = Now,
            Status = session.Traffic,
        }.Encode()),
        WinStationClass.UserToken => (UserTokenHandle.Decode(request) with { Handle = 0x1234 }).Encode(),
        WinStationClass.VideoData => new VideoMode(1920, 1080, 8).Encode(),
        WinStationClass.ConnectionDriver => new ConnectionDriver { Name = "none" }.Encode(),
        WinStationClass.VirtualData => [1, 2, 3, 4, 5, 6, 7, 8],
        WinStationClass.LoadBalanceSessionTarget => Number(uint.MaxValue),
        WinStationClass.LoadIndicator =>
            new LoadIndicator { RemainingSessions = 9, LoadFactor = LoadFactor.Processor }.Encode(),
        WinStationClass.ShadowInformation =>
            new ShadowInformation { State = ShadowState.Shadowed, SessionId = 1 }.Encode(),
        WinStationClass.ProductIds => new ProductIds { ProductId = "12345", SessionId = session.Id }.Encode(),
        WinStationClass.LockedState => Number(session.IsLocked ? 1u : 0),
        WinStationClass.RemoteAddress => WinStationRemoteAddress.Encode(session.RemoteAddress),
        WinStationClass.IdleTime => Number(180),
        WinStationClass.LastReconnectType => Number((uint)ReconnectType.Automatic),
        WinStationClass.DisallowAutoReconnect => [session.DisallowsReconnect ? (byte)1 : (byte)0],
        WinStationClass.ReconnectedFromId => Number(7),
        WinStationClass.EffectsPolicy => Number(3),
        WinStationClass.Type => Number((uint)session.Type),

        // Larger than what a client can guess, from an old server.
        WinStationClass.InformationEx => new byte[IsOld ? 5000 : 1224],
        WinStationClass.ActivityId when !IsOld => Activity.ToByteArray(),
        _ => null,
    };

    private static bool Set(ServedSession session, WinStationClass infoClass, byte[] buffer)
    {
        switch (infoClass)
        {
            case WinStationClass.Configuration:
                session.Configuration = WinStationConfiguration.Decode(buffer);
                return true;
            case WinStationClass.TransportParameters:
                session.Transport = TransportParameters.Decode(buffer);
                return true;
            case WinStationClass.Trace or WinStationClass.SystemTrace:
                session.Log.Add($"{infoClass} {TraceSettings.Decode(buffer).FileName}");
                return true;
            case WinStationClass.Beep:
                session.Log.Add($"beep {BinaryPrimitives.ReadUInt32LittleEndian(buffer)}");
                return true;
            case WinStationClass.NtSecurity:
                session.Log.Add("attention");
                return true;
            case WinStationClass.ClientData:
                session.Log.Add($"data {ClientData.Decode(buffer).Name}");
                return true;
            case WinStationClass.LockedState:
                session.IsLocked = BinaryPrimitives.ReadUInt32LittleEndian(buffer) != 0;
                return true;
            case WinStationClass.DisallowAutoReconnect:
                session.DisallowsReconnect = BinaryPrimitives.ReadUInt32LittleEndian(buffer) != 0;
                return true;
            default:
                return false;
        }
    }

    private static byte[] Number(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
        return bytes;
    }
}
