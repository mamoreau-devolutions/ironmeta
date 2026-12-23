using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>
/// The WinStations and the processes of a server, and its shutdown, on a connection bound to
/// <see cref="WinStation.Interface"/>. A session ID of <see cref="CurrentSession"/> is that of the caller.
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed partial class WinStationClient(RpcClient rpc)
{
    public const int CurrentSession = -1;

    /// <summary>The largest count the interface allows.</summary>
    private const uint MaxProcesses = WinStation.MaxBuffer;

    private const uint StatusBufferTooSmall = 0xC000_0023;

    /// <summary><c>ERROR_INSUFFICIENT_BUFFER</c>, which newer servers return instead.</summary>
    private const uint InsufficientBuffer = 0x8007_007A;

    private const uint StatusNoMoreEntries = 0x8000_001A;

    private const uint StatusAccessDenied = 0xC000_0022;

    /// <summary><c>WINSTATIONNAME_LENGTH</c> and the NUL.</summary>
    private const int NameLength = 33;

    /// <summary>The sessions asked for in one call of <c>RpcWinStationEnumerate</c>.</summary>
    private const int EnumerationCount = 64;

    /// <summary>More sessions than a server can have, to stop at a server that never ends its list.</summary>
    private const int MaxSessions = 0x10000;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>
    /// Checks that the server answers. Windows Server 2025 no longer has this.
    /// </summary>
    public Task PingAsync(CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.ServerPing, server => server, cancellationToken);

    /// <summary>The sessions that the caller may query, listeners included.</summary>
    public Task<IReadOnlyList<WinStationSession>> GetSessionsAsync(CancellationToken cancellationToken = default) =>
        WithServerAsync<IReadOnlyList<WinStationSession>>(
            async server =>
            {
                var sessions = new List<WinStationSession>();
                var index = 0u;
                while (true)
                {
                    var room = new byte[EnumerationCount * WinStationSession.Size];
                    var response = await Rpc
                        .CallAsync(
                            WinStation.Enumerate,
                            (server, (uint)EnumerationCount, room, index),
                            cancellationToken)
                        .ConfigureAwait(false);
                    Check(WinStation.Enumerate.Name, response.Status, response.IsOk);
                    if (response.Status == StatusNoMoreEntries || response.Count == 0)
                    {
                        return sessions;
                    }

                    // An index that stays would make this loop for ever.
                    var length = (long)response.Count * WinStationSession.Size;
                    if (response.Index <= index || length > (response.Sessions?.Length ?? 0))
                    {
                        throw new WireFormatException(
                            $"{response.Count} sessions up to the index {response.Index}, after {index}, "
                            + $"in a buffer of "
                            + $"{response.Sessions?.Length ?? 0} bytes");
                    }

                    sessions.AddRange(WinStationSession.DecodeAll(response.Sessions.AsSpan(0, (int)length)));
                    if (sessions.Count > MaxSessions)
                    {
                        throw new WireFormatException($"more than {MaxSessions} sessions");
                    }

                    index = response.Index;
                }
            },
            cancellationToken);

    /// <summary>Renames a WinStation. Names have up to 32 characters.</summary>
    public Task RenameAsync(string oldName, string newName, CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.Rename, server => (server, oldName, newName), cancellationToken);

    /// <summary>The session of a WinStation, such as <c>Console</c>.</summary>
    public Task<int> GetSessionIdAsync(string name, CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var (status, id, isOk) = await Rpc
                    .CallAsync(WinStation.LogonIdFromWinStationName, (server, name), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.LogonIdFromWinStationName.Name, status, isOk);
                return (int)id;
            },
            cancellationToken);

    /// <summary>The WinStation of a session.</summary>
    public Task<string> GetSessionNameAsync(int sessionId, CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var request = (server, (uint)sessionId, new ushort[NameLength]);
                var (status, name, isOk) = await Rpc
                    .CallAsync(WinStation.WinStationNameFromLogonId, request, cancellationToken).ConfigureAwait(false);
                Check(WinStation.WinStationNameFromLogonId.Name, status, isOk);
                return WindowsTypes.Text(name);
            },
            cancellationToken);

    /// <summary>Shows a message box in a session.</summary>
    /// <param name="sessionId">The session.</param>
    /// <param name="title">The title, of up to 1023 characters.</param>
    /// <param name="message">The text, of up to 1023 characters.</param>
    /// <param name="style">The <c>MB_*</c> buttons and icon of <c>MessageBox</c>.</param>
    /// <param name="timeout">How long the box stays; for ever if it is zero. In seconds, rounded up.</param>
    /// <param name="wait">Whether to wait for the user's answer, or for the timeout.</param>
    /// <param name="cancellationToken">Cancels the call; the box stays.</param>
    /// <returns>
    /// The button (<c>IDOK</c>, ...), <c>IDTIMEOUT</c> (32000), or <c>IDASYNC</c> (32001) without
    /// <paramref name="wait"/>.
    /// </returns>
    public Task<uint> SendMessageAsync(
        int sessionId,
        string title,
        string message,
        uint style = 0,
        TimeSpan timeout = default,
        bool wait = false,
        CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var request = new SendMessageRequest
                {
                    Server = server,
                    SessionId = (uint)sessionId,
                    Title = title,
                    Message = message,
                    Style = style,
                    Timeout = checked((uint)Math.Ceiling(timeout.TotalSeconds)),
                    DoNotWait = !wait,
                };
                var (status, response, isOk) = await Rpc.CallAsync(WinStation.SendMessage, request, cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.SendMessage.Name, status, isOk);
                return response;
            },
            cancellationToken);

    /// <summary>
    /// Connects the client of a session to another session, as <see cref="TerminalServicesClient.ConnectAsync"/> does.
    /// </summary>
    /// <param name="sessionId">The session to connect, which becomes active.</param>
    /// <param name="targetSessionId">
    /// The session whose client goes over to it, and which is disconnected. Without a client the call fails with
    /// 0x80071B9D.
    /// </param>
    /// <param name="password">
    /// The password of the user of <paramref name="sessionId"/>; empty when that is the caller too.
    /// </param>
    /// <param name="wait">Whether to wait until it is done.</param>
    /// <param name="cancellationToken">Cancels the call; the client may have gone over.</param>
    /// <exception cref="InvalidOperationException">
    /// There is a password and the connection does not have <see cref="Pdu.AuthLevel.PacketPrivacy"/>; nothing is sent.
    /// </exception>
    public Task ConnectAsync(
        int sessionId,
        int targetSessionId,
        string password = "",
        bool wait = true,
        CancellationToken cancellationToken = default)
    {
        TerminalServicesTypes.CheckPassword(Rpc, password);
        return ActAsync(
            WinStation.Connect,
            server => new ConnectWinStationRequest
            {
                Server = server,
                ClientSessionId = (uint)sessionId,
                ConnectSessionId = (uint)sessionId,
                TargetSessionId = (uint)targetSessionId,
                Password = password,
                Wait = wait,
            },
            cancellationToken);
    }

    /// <summary>Disconnects the client of a session, which goes on.</summary>
    public Task DisconnectAsync(int sessionId, bool wait = true, CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.Disconnect, server => (server, (uint)sessionId, wait), cancellationToken);

    /// <summary>Ends a session. What its user has not saved is lost.</summary>
    public Task ResetAsync(int sessionId, bool wait = true, CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.Reset, server => (server, (uint)sessionId, wait), cancellationToken);

    /// <summary>
    /// Opens a server handle to wait for events with. Its waits have to have a connection of their own: see
    /// <see cref="WinStationEvents"/>.
    /// </summary>
    public async Task<WinStationEvents> OpenEventsAsync(CancellationToken cancellationToken = default) =>
        new(this, await OpenServerAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Shows a session in another one, on Windows versions before Windows 8.1. <see cref="SessionEnvironmentClient"/>
    /// is for the later ones.
    /// </summary>
    /// <param name="sessionId">The session of the caller, which has a remote client.</param>
    /// <param name="targetSessionId">The session to show.</param>
    /// <param name="targetServer">Its server; null for this one.</param>
    /// <param name="hotKey">The virtual key that ends it, together with the modifiers.</param>
    /// <param name="modifiers">1 for Shift, 2 for Ctrl and 4 for Alt.</param>
    /// <param name="cancellationToken">Cancels the call, which lasts as long as the shadowing.</param>
    public Task ShadowAsync(
        int sessionId,
        int targetSessionId,
        string? targetServer = null,
        byte hotKey = 0x6A,
        ushort modifiers = 2,
        CancellationToken cancellationToken = default) =>
        ActAsync(
            WinStation.Shadow,
            server => (server, (uint)sessionId, targetServer, (uint)targetSessionId, hotKey, modifiers),
            cancellationToken);

    /// <summary>
    /// Ends the shadowing of a session. Windows Server 2025 no longer has this.
    /// </summary>
    public Task StopShadowAsync(int sessionId, bool wait = true, CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.ShadowStop, server => (server, (uint)sessionId, wait), cancellationToken);

    /// <summary>The processes of all the sessions, as far as the caller may see them.</summary>
    public Task<IReadOnlyList<ServerProcess>> GetProcessesAsync(CancellationToken cancellationToken = default) =>
        WithServerAsync<IReadOnlyList<ServerProcess>>(
            async server =>
            {
                var response = await Rpc
                    .CallAsync(WinStation.GetAllProcesses, (server, 0u, MaxProcesses), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.GetAllProcesses.Name, response.Status, response.IsOk);
                IReadOnlyList<ServerProcess> processes = response.Processes ?? [];
                return processes.Count == response.Count
                    ? processes
                    : throw new WireFormatException($"{processes.Count} processes with the count {response.Count}");
            },
            cancellationToken);

    /// <summary>As <see cref="GetProcessesAsync"/>, for servers before Windows Vista.</summary>
    public Task<IReadOnlyList<ServerProcess>> GetProcessesLegacyAsync(CancellationToken cancellationToken = default) =>
        WithServerAsync<IReadOnlyList<ServerProcess>>(
            async server =>
            {
                var response = await Rpc
                    .CallAsync(WinStation.GetAllProcessesLegacy, (server, 0u, MaxProcesses), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.GetAllProcessesLegacy.Name, response.Status, response.IsOk);
                return response.Processes ?? [];
            },
            cancellationToken);

    /// <summary>
    /// The buffer of <c>RpcWinStationEnumerateProcesses</c>, for Windows NT 4.0 clients: raw, since its structures
    /// are not documented. Windows Server 2025 no longer has this.
    /// </summary>
    /// <param name="length">The size of the buffer, up to 32768.</param>
    /// <param name="old">Whether to use the older <c>OldRpcWinStationEnumerateProcesses</c>.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<byte[]> EnumerateProcessesAsync(
        int length = (int)WinStation.MaxBuffer, bool old = false, CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var operation = old ? WinStation.OldEnumerateProcesses : WinStation.EnumerateProcesses;
                var (status, buffer, isOk) = await Rpc.CallAsync(operation, (server, (uint)length), cancellationToken)
                    .ConfigureAwait(false);
                Check(operation.Name, status, isOk);
                return buffer;
            },
            cancellationToken);

    /// <summary>The SID of the user of a process, in its binary form.</summary>
    /// <param name="processId">The process.</param>
    /// <param name="startTime">
    /// Its <see cref="ProcessInformation.StartTime"/>, to the tick: another process may have got the ID since.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<byte[]> GetProcessSidAsync(
        uint processId, DateTime startTime, CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                // The largest SID of Windows. The server says so if it needs more.
                var length = 68;
                while (true)
                {
                    var request = (server, processId, (DateTime?)startTime, new byte[length], (uint)length);
                    var (status, sid, needed, isOk) = await Rpc
                        .CallAsync(WinStation.GetProcessSid, request, cancellationToken).ConfigureAwait(false);
                    if (!isOk
                        && status is StatusBufferTooSmall or InsufficientBuffer
                        && needed > length
                        && needed <= 1024)
                    {
                        length = (int)needed;
                        continue;
                    }

                    Check(WinStation.GetProcessSid.Name, status, isOk);

                    // What follows the SID in the buffer is not part of it.
                    var size = sid is { Length: >= 8 } ? 8 + (sid[1] * 4) : int.MaxValue;
                    return size <= sid?.Length
                        ? sid[..size]
                        : throw new WireFormatException($"{sid?.Length ?? 0} bytes are not a SID");
                }
            },
            cancellationToken);

    public Task TerminateProcessAsync(
        uint processId, uint exitCode = 1, CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.TerminateProcess, server => (server, processId, exitCode), cancellationToken);

    /// <summary>Shuts down or restarts the server at once.</summary>
    public Task ShutdownAsync(ShutdownActions actions, CancellationToken cancellationToken = default) =>
        ActAsync(
            WinStation.ShutdownSystem,
            server => (server, WinStation.CurrentSession, (uint)actions),
            cancellationToken);

    /// <summary>The counters of the server: those given, or all of them.</summary>
    public Task<IReadOnlyList<SessionCounter>> GetCountersAsync(
        IEnumerable<SessionCounterId>? ids = null, CancellationToken cancellationToken = default) =>
        WithServerAsync<IReadOnlyList<SessionCounter>>(
            async server =>
            {
                SessionCounter[] request =
                    [.. (ids ?? Enum.GetValues<SessionCounterId>()).Select(id => new SessionCounter { Id = id })];
                var (status, counters, isOk) = await Rpc
                    .CallAsync(WinStation.GetTermSrvCountersValue, (server, request), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.GetTermSrvCountersValue.Name, status, isOk);
                return counters.Length == request.Length
                    ? counters
                    : throw new WireFormatException($"{counters.Length} counters for a request of {request.Length}");
            },
            cancellationToken);

    /// <summary>
    /// The network adapter of a number, for a transport such as <c>tcp</c>; 0 is all the adapters. Windows Server
    /// 2025 no longer has this.
    /// </summary>
    public Task<string> GetLanAdapterNameAsync(
        int adapter = 0, string protocol = "tcp", CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var (status, name, isOk) = await Rpc
                    .CallAsync(WinStation.GetLanAdapterName, (server, protocol, (uint)adapter), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.GetLanAdapterName.Name, status, isOk);
                return WindowsTypes.Text(name);
            },
            cancellationToken);

    /// <summary>
    /// Makes the server read its settings from the registry again. Windows Server 2025 no longer has this.
    /// </summary>
    public Task ReadRegistryAsync(CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.ReadRegistry, server => server, cancellationToken);

    /// <summary>
    /// Makes the server read its settings again: all of them from the registry, or those that the session directory
    /// has. Windows Server 2025 no longer has this.
    /// </summary>
    public Task UpdateSettingsAsync(bool sessionDirectory = false, CancellationToken cancellationToken = default) =>
        ActAsync(
            WinStation.UpdateSettings, server => (server, sessionDirectory ? 1u : 0, 0u), cancellationToken);

    /// <summary>
    /// Makes the server read the security of its WinStations again, for the sessions to come. Windows Server 2025 no
    /// longer has this.
    /// </summary>
    public Task ReInitializeSecurityAsync(CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.ReInitializeSecurity, server => server, cancellationToken);

    /// <summary>Whether a session is one of Remote Assistance.</summary>
    public Task<bool> IsHelpAssistantSessionAsync(int sessionId, CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var (status, isHelpAssistant) = await Rpc
                    .CallAsync(WinStation.IsHelpAssistantSession, (server, (uint)sessionId), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.IsHelpAssistantSession.Name, status, isHelpAssistant || status == 0);
                return isHelpAssistant;
            },
            cancellationToken);

    /// <summary>
    /// The policies of the server, on Windows XP and Windows Server 2003: a raw <c>POLICY_TS_MACHINE</c>.
    /// </summary>
    public Task<byte[]> GetMachinePolicyAsync(CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                const int Size = 5728;
                var (policy, isOk) = await Rpc
                    .CallAsync(WinStation.GetMachinePolicy, (server, new byte[Size]), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.GetMachinePolicy.Name, 0, isOk);
                return policy;
            },
            cancellationToken);

    /// <summary>Whether connecting from a session to a session of a server would show it in itself.</summary>
    public Task<bool> IsLoopBackAsync(
        int clientSessionId, int targetSessionId, string targetServer, CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var request = (server, (uint)clientSessionId, (uint)targetSessionId, targetServer);
                var (status, isLoop) = await Rpc.CallAsync(WinStation.CheckLoopBack, request, cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.CheckLoopBack.Name, status, !isLoop || status == StatusAccessDenied);
                return isLoop;
            },
            cancellationToken);

    /// <summary>
    /// Makes the server connect to a client that listens at an IPv4 address, for a caller that runs as SYSTEM.
    /// </summary>
    public Task ConnectCallbackAsync(IPEndPoint address, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("the server only connects to IPv4 addresses", nameof(address));
        }

        // TDI_ADDRESS_IP: the port and the address in network byte order, and 8 zeros, without padding.
        var bytes = new byte[14];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, (ushort)address.Port);
        address.Address.TryWriteBytes(bytes.AsSpan(2), out _);
        return ActAsync(WinStation.ConnectCallback, server => (server, 0u, 2u, bytes), cancellationToken);
    }

    /// <summary>Checks that the session directory on a server answers.</summary>
    public Task OpenSessionDirectoryAsync(string server, CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.OpenSessionDirectory, handle => (handle, server), cancellationToken);

    /// <summary>
    /// Breaks into the debugger of a session, or of the service with -2. Without a debugger that can end it.
    /// </summary>
    public Task BreakPointAsync(int sessionId, bool kernel = false, CancellationToken cancellationToken = default) =>
        ActAsync(WinStation.BreakPoint, server => (server, (uint)sessionId, kernel), cancellationToken);

    internal static void Check(string operation, uint status, bool isOk)
    {
        if (!isOk)
        {
            // Windows says no without a reason to what it no longer has.
            var reason = status == 0 ? "is not supported by the server" : $"failed with status 0x{status:X8}";
            throw new RpcException(RpcError.Status, $"{operation} {reason}", status);
        }
    }

    /// <summary>
    /// Closes a handle once its work is done. A failure is ignored: it changes nothing to the work, and the server
    /// closes the handles of a connection that ends.
    /// </summary>
    internal async Task CloseServerAsync(ContextHandle server)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await Rpc.CallAsync(WinStation.CloseServerEx, server, timeout.Token).ConfigureAwait(false);
        }
        catch (RpcException e) when (e.Error == RpcError.Fault)
        {
            // An old server only has the operation that cannot tell the client that the handle is gone.
            await Rpc.CloseAsync(WinStation.CloseServer, server).ConfigureAwait(false);
        }
        catch (Exception e) when (e is RpcException or OperationCanceledException or WireFormatException)
        {
            // Nothing to do about it.
        }
    }

    private async Task<ContextHandle> OpenServerAsync(CancellationToken cancellationToken)
    {
        var (status, server, isOk) = await Rpc.CallAsync(WinStation.OpenServer, default, cancellationToken)
            .ConfigureAwait(false);
        Check(WinStation.OpenServer.Name, status, isOk);
        return server;
    }

    private Task ActAsync<TRequest>(
        RpcOperation<TRequest, (uint Status, bool IsOk)> operation,
        Func<ContextHandle, TRequest> request,
        CancellationToken cancellationToken) =>
        WithServerAsync(
            async server =>
            {
                var (status, isOk) = await Rpc.CallAsync(operation, request(server), cancellationToken)
                    .ConfigureAwait(false);
                Check(operation.Name, status, isOk);
                return true;
            },
            cancellationToken);

    private async Task<T> WithServerAsync<T>(Func<ContextHandle, Task<T>> action, CancellationToken cancellationToken)
    {
        var server = await OpenServerAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await action(server).ConfigureAwait(false);
        }
        finally
        {
            await CloseServerAsync(server).ConfigureAwait(false);
        }
    }
}
