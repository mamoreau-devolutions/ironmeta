using System.Collections.Frozen;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>
/// The operations of an interface of the terminal services, by what they do: for the rules of a proxy.
/// </summary>
/// <remarks>
/// <para>
/// To let clients only read, allow <see cref="Reading"/> of each interface of <see cref="All"/>, for example with
/// <c>RpcPolicy.AllowOperations(operations.Interface, operations.Reading)</c>. A rule that denies <see cref="Acting"/>
/// instead lets through the operations that the protocol does not describe, and Windows has some.
/// </para>
/// <para>
/// This goes by the number of the operation, which a proxy sees whatever the protection. Two that read have a parameter
/// that does more, for a caller with the rights: <c>RpcWinStationWaitSystemEvent</c> can end the waits of all the
/// clients, and <c>RpcWinStationQueryInformation</c> can give a process of the server the token of a user.
/// </para>
/// </remarks>
public sealed class InterfaceOperations
{
    private InterfaceOperations(SyntaxId syntax, ushort[] reading, ushort[] acting)
    {
        Interface = syntax;
        Reading = reading.ToFrozenSet();
        Acting = acting.ToFrozenSet();
    }

    /// <summary><c>TermSrvSession</c>. A message box counts as acting, since it disturbs a user.</summary>
    public static InterfaceOperations Sessions { get; } = new(
        LocalSessionManager.SessionInterface,
        [
            LocalSessionManager.OpenSession.Opnum,
            LocalSessionManager.CloseSession.Opnum,
            LocalSessionManager.GetUserName.Opnum,
            LocalSessionManager.GetTerminalName.Opnum,
            LocalSessionManager.GetState.Opnum,
            LocalSessionManager.IsSessionDesktopLocked.Opnum,
            LocalSessionManager.GetTimes.Opnum,
            LocalSessionManager.GetSessionCounters.Opnum,
            LocalSessionManager.GetSessionInformation.Opnum,
            LocalSessionManager.GetLoggedOnCount.Opnum,
            LocalSessionManager.GetSessionType.Opnum,
            LocalSessionManager.GetSessionInformationEx.Opnum,
            LocalSessionManager.GetActivityId.Opnum,
        ],
        [
            LocalSessionManager.Connect.Opnum,
            LocalSessionManager.Disconnect.Opnum,
            LocalSessionManager.Logoff.Opnum,
            LocalSessionManager.ShowMessageBox.Opnum,
        ]);

    /// <summary><c>TermSrvEnumeration</c>, which only reads.</summary>
    public static InterfaceOperations Enumeration { get; } = new(
        LocalSessionManager.EnumerationInterface,
        [
            LocalSessionManager.OpenEnum.Opnum,
            LocalSessionManager.CloseEnum.Opnum,
            LocalSessionManager.FilterByState.Opnum,
            LocalSessionManager.FilterByCallersName.Opnum,
            LocalSessionManager.EnumAddFilter.Opnum,
            LocalSessionManager.GetEnumResult.Opnum,
            LocalSessionManager.FilterBySessionType.Opnum,
            LocalSessionManager.GetSessionIds.Opnum,
            LocalSessionManager.GetEnumResultEx.Opnum,
            LocalSessionManager.GetAllSessions.Opnum,
            LocalSessionManager.GetAllSessionsEx.Opnum,
        ],
        []);

    /// <summary><c>TermSrvNotification</c>, which only reads.</summary>
    public static InterfaceOperations Notifications { get; } = new(
        SessionNotification.Interface,
        [
            SessionNotification.WaitForSessionState.Opnum,
            SessionNotification.RegisterAsyncNotification.Opnum,
            SessionNotification.WaitAsyncNotification.Opnum,
            SessionNotification.UnRegisterAsyncNotification.Opnum,
        ],
        []);

    /// <summary><c>RCMPublic</c>, which only reads.</summary>
    public static InterfaceOperations Connections { get; } = new(
        RemoteConnectionManager.Interface,
        [
            RemoteConnectionManager.GetClientData.Opnum,
            RemoteConnectionManager.GetConfigData.Opnum,
            RemoteConnectionManager.GetProtocolStatus.Opnum,
            RemoteConnectionManager.GetLastInputTime.Opnum,
            RemoteConnectionManager.GetRemoteAddress.Opnum,
            RemoteConnectionManager.GetAllListeners.Opnum,
            RemoteConnectionManager.GetSessionProtocolLastInputTime.Opnum,
            RemoteConnectionManager.GetUserCertificates.Opnum,
            RemoteConnectionManager.QuerySessionData.Opnum,
        ],
        []);

    /// <summary><c>RCMListener</c>.</summary>
    public static InterfaceOperations Listeners { get; } = new(
        RemoteConnectionListener.Interface,
        [
            RemoteConnectionListener.OpenListener.Opnum,
            RemoteConnectionListener.CloseListener.Opnum,
            RemoteConnectionListener.IsListening.Opnum,
        ],
        [RemoteConnectionListener.StopListener.Opnum, RemoteConnectionListener.StartListener.Opnum]);

    /// <summary><c>TSVIPPublic</c>, which only reads.</summary>
    public static InterfaceOperations VirtualAddresses { get; } =
        new(VirtualIp.Interface, [VirtualIp.GetSessionIP.Opnum], []);

    /// <summary><c>SessEnvPublicRpc</c>, which only shadows.</summary>
    public static InterfaceOperations Shadowing { get; } =
        new(SessionEnvironment.Interface, [], [SessionEnvironment.Shadow2.Opnum]);

    /// <summary>
    /// <c>IcaApi</c>. What makes the server read its settings again or connect to another computer counts as acting.
    /// </summary>
    public static InterfaceOperations WinStations { get; } = new(
        WinStation.Interface,
        [
            WinStation.OpenServer.Opnum,
            WinStation.CloseServer.Opnum,
            WinStation.CloseServerEx.Opnum,
            WinStation.ServerPing.Opnum,
            WinStation.Enumerate.Opnum,
            WinStation.QueryInformation.Opnum,
            WinStation.LogonIdFromWinStationName.Opnum,
            WinStation.WinStationNameFromLogonId.Opnum,
            WinStation.WaitSystemEvent.Opnum,
            WinStation.OldEnumerateProcesses.Opnum,
            WinStation.EnumerateProcesses.Opnum,
            WinStation.GetAllProcessesLegacy.Opnum,
            WinStation.GetAllProcesses.Opnum,
            WinStation.GetProcessSid.Opnum,
            WinStation.GetTermSrvCountersValue.Opnum,
            WinStation.GetLanAdapterName.Opnum,
            WinStation.IsHelpAssistantSession.Opnum,
            WinStation.GetMachinePolicy.Opnum,
            WinStation.CheckLoopBack.Opnum,
        ],
        [
            WinStation.Rename.Opnum,
            WinStation.SetInformation.Opnum,
            WinStation.SendMessage.Opnum,
            WinStation.Connect.Opnum,
            WinStation.Disconnect.Opnum,
            WinStation.Reset.Opnum,
            WinStation.ShutdownSystem.Opnum,
            WinStation.Shadow.Opnum,
            WinStation.ShadowStop.Opnum,
            WinStation.BreakPoint.Opnum,
            WinStation.ReadRegistry.Opnum,
            WinStation.TerminateProcess.Opnum,
            WinStation.ReInitializeSecurity.Opnum,
            WinStation.UpdateSettings.Opnum,
            WinStation.ConnectCallback.Opnum,
            WinStation.OpenSessionDirectory.Opnum,
        ]);

    /// <summary>Those of every interface of the terminal services.</summary>
    public static IReadOnlyList<InterfaceOperations> All { get; } =
    [
        Sessions, Enumeration, Notifications, Connections, Listeners, VirtualAddresses, Shadowing, WinStations,
    ];

    public SyntaxId Interface { get; }

    /// <summary>The opnums that read, open and close handles, and wait.</summary>
    public IReadOnlySet<ushort> Reading { get; }

    /// <summary>The opnums that change something, end something, or reach a user.</summary>
    public IReadOnlySet<ushort> Acting { get; }
}
