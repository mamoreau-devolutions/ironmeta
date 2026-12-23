using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <content><c>RpcWinStationQueryInformation</c> and <c>RpcWinStationSetInformation</c>.</content>
public sealed partial class WinStationClient
{
    /// <summary>Queries any class, raw.</summary>
    /// <param name="sessionId">The session.</param>
    /// <param name="infoClass">What to query.</param>
    /// <param name="buffer">
    /// What to send: as many bytes as the answer has, up to 32768, with the members that the class wants to know. It
    /// is not changed. Windows Server 2025 refuses another size with 0xC00000E8.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <returns>The answer. When the server asks for a larger buffer, it gets one.</returns>
    public async Task<byte[]> QueryInformationAsync(
        int sessionId, WinStationClass infoClass, byte[] buffer, CancellationToken cancellationToken = default)
    {
        var (answer, length) = await QueryAsync(sessionId, infoClass, buffer, cancellationToken).ConfigureAwait(false);
        return length < answer.Length ? answer[..(int)length] : answer;
    }

    /// <summary>Sets any class, raw. The server does not keep the buffer.</summary>
    public Task SetInformationAsync(
        int sessionId, WinStationClass infoClass, byte[] buffer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        return WithServerAsync(
            async server =>
            {
                var request = (server, (uint)sessionId, (uint)infoClass, buffer);
                var (status, _, isOk) = await Rpc.CallAsync(WinStation.SetInformation, request, cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.SetInformation.Name, status, isOk);
                return true;
            },
            cancellationToken);
    }

    /// <summary>Whether the WinStation of a session is enabled, and how many sessions it may have.</summary>
    public async Task<WinStationCreateInformation> GetCreateInformationAsync(
        int sessionId, CancellationToken cancellationToken = default) => WinStationCreateInformation.Decode(
        await QueryAsync(sessionId, WinStationClass.CreateData, WinStationCreateInformation.Size, cancellationToken)
            .ConfigureAwait(false));

    /// <summary>The configuration of the WinStation of a session.</summary>
    public async Task<WinStationConfiguration> GetConfigurationAsync(
        int sessionId, CancellationToken cancellationToken = default)
    {
        var request = new WinStationConfiguration().Encode();
        var (answer, _) = await QueryAsync(sessionId, WinStationClass.Configuration, request, cancellationToken)
            .ConfigureAwait(false);

        // A server that asked for more room than the documented frame has the structure itself.
        return answer.Length >= WinStationConfiguration.Size2
            ? WinStationConfiguration.DecodeStructure(answer)
            : WinStationConfiguration.Decode(answer);
    }

    /// <summary>Merges a configuration into that of a session.</summary>
    /// <exception cref="InvalidOperationException">
    /// There is a password and the connection does not have <see cref="Pdu.AuthLevel.PacketPrivacy"/>; nothing is sent.
    /// </exception>
    public async Task SetConfigurationAsync(
        int sessionId, WinStationConfiguration configuration, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        TerminalServicesTypes.CheckPassword(Rpc, configuration.User.Password);
        var buffer = configuration.Encode();
        try
        {
            await SetInformationAsync(sessionId, WinStationClass.Configuration, buffer, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>
    /// The parameters of a transport of a session. Windows Server 2025 has none: it answers with the class alone.
    /// </summary>
    public async Task<TransportParameters> GetTransportParametersAsync(
        int sessionId,
        TransportClass transport = TransportClass.Network,
        CancellationToken cancellationToken = default)
    {
        var request = new TransportParameters { Class = transport }.Encode();
        var (answer, _) = await QueryAsync(
            sessionId, WinStationClass.TransportParameters, request, cancellationToken).ConfigureAwait(false);
        return TransportParameters.Decode(answer);
    }

    public Task SetTransportParametersAsync(
        int sessionId, TransportParameters parameters, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        return SetInformationAsync(
            sessionId, WinStationClass.TransportParameters, parameters.Encode(), cancellationToken);
    }

    /// <summary>The protocol driver of a session.</summary>
    public async Task<DriverConfiguration> GetDriverAsync(
        int sessionId, CancellationToken cancellationToken = default) => DriverConfiguration.Decode(
        await QueryVariableAsync(
            sessionId, WinStationClass.Driver, DriverConfiguration.Size, "WDCONFIG", cancellationToken)
            .ConfigureAwait(false));

    /// <summary>
    /// The transport driver of a session. Windows Server 2025 has none: it answers without a name and parameters.
    /// </summary>
    public async Task<TransportConfiguration> GetTransportAsync(
        int sessionId, CancellationToken cancellationToken = default)
    {
        var request = new TransportConfiguration().Encode();
        var (answer, _) = await QueryAsync(sessionId, WinStationClass.Transport, request, cancellationToken)
            .ConfigureAwait(false);
        return TransportConfiguration.Decode(answer);
    }

    /// <summary>The client connected to a session, with the name of its computer.</summary>
    public async Task<SessionClient> GetSessionClientAsync(
        int sessionId, CancellationToken cancellationToken = default) => SessionClient.Decode(
        await QueryVariableAsync(
            sessionId, WinStationClass.Client, SessionClient.Size, "WINSTATIONCLIENT", cancellationToken)
            .ConfigureAwait(false));

    /// <summary>The state, the user, the times and the traffic of a session.</summary>
    public async Task<WinStationInformation> GetInformationAsync(
        int sessionId, CancellationToken cancellationToken = default) => WinStationInformation.Decode(
        await QueryVariableAsync(
            sessionId,
            WinStationClass.Information,
            WinStationInformation.Size,
            "WINSTATIONINFORMATION",
            cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// A handle to the token of the user of a session, in a process of the server: only for a caller that runs there
    /// as SYSTEM.
    /// </summary>
    public async Task<UserTokenHandle> GetUserTokenAsync(
        int sessionId, ulong processId, ulong threadId, CancellationToken cancellationToken = default) =>
        UserTokenHandle.Decode(await QueryInformationAsync(
            sessionId,
            WinStationClass.UserToken,
            new UserTokenHandle(processId, threadId, 0).Encode(),
            cancellationToken).ConfigureAwait(false));

    public async Task<VideoMode> GetVideoModeAsync(int sessionId, CancellationToken cancellationToken = default) =>
        VideoMode.Decode(await QueryAsync(sessionId, WinStationClass.VideoData, VideoMode.Size, cancellationToken)
            .ConfigureAwait(false));

    public async Task<ConnectionDriver> GetConnectionDriverAsync(
        int sessionId, CancellationToken cancellationToken = default) => ConnectionDriver.Decode(
        await QueryAsync(sessionId, WinStationClass.ConnectionDriver, ConnectionDriver.Size, cancellationToken)
            .ConfigureAwait(false));

    /// <summary>How much more the server can take.</summary>
    public async Task<LoadIndicator> GetLoadIndicatorAsync(
        int sessionId = CurrentSession, CancellationToken cancellationToken = default) => LoadIndicator.Decode(
        await QueryAsync(sessionId, WinStationClass.LoadIndicator, LoadIndicator.Size, cancellationToken)
            .ConfigureAwait(false));

    /// <summary>Whether a session is shadowed, or shadows another one.</summary>
    public async Task<ShadowInformation> GetShadowInformationAsync(
        int sessionId, CancellationToken cancellationToken = default) => ShadowInformation.Decode(
        await QueryAsync(sessionId, WinStationClass.ShadowInformation, ShadowInformation.Size, cancellationToken)
            .ConfigureAwait(false));

    public async Task<ProductIds> GetProductIdsAsync(int sessionId, CancellationToken cancellationToken = default) =>
        ProductIds.Decode(await QueryAsync(sessionId, WinStationClass.ProductIds, ProductIds.Size, cancellationToken)
            .ConfigureAwait(false));

    /// <summary>
    /// The address from which the client of a session is connected, as the server sees it; null without a remote
    /// client. Windows Server 2025 may fail with 0x80070057 instead, which can mean other things too.
    /// </summary>
    public async Task<IPEndPoint?> GetRemoteAddressAsync(
        int sessionId, CancellationToken cancellationToken = default) => WinStationRemoteAddress.Decode(
        await QueryAsync(sessionId, WinStationClass.RemoteAddress, WinStationRemoteAddress.Size, cancellationToken)
            .ConfigureAwait(false));

    /// <summary>Whether a session is locked.</summary>
    public async Task<bool> IsLockedAsync(int sessionId, CancellationToken cancellationToken = default) =>
        await QueryNumberAsync(sessionId, WinStationClass.LockedState, cancellationToken).ConfigureAwait(false) != 0;

    /// <summary>Tells the server that a session was locked or unlocked, for the processes that want to know.</summary>
    public Task SetLockedAsync(int sessionId, bool isLocked, CancellationToken cancellationToken = default) =>
        SetNumberAsync(sessionId, WinStationClass.LockedState, isLocked ? 1u : 0, cancellationToken);

    /// <summary>How long the user of a session has done nothing.</summary>
    public async Task<TimeSpan> GetIdleTimeAsync(int sessionId, CancellationToken cancellationToken = default) =>
        TimeSpan.FromSeconds(
            await QueryNumberAsync(sessionId, WinStationClass.IdleTime, cancellationToken).ConfigureAwait(false));

    /// <summary>How a session was last reconnected.</summary>
    public async Task<ReconnectType> GetLastReconnectTypeAsync(
        int sessionId, CancellationToken cancellationToken = default) =>
        (ReconnectType)await QueryNumberAsync(sessionId, WinStationClass.LastReconnectType, cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// The value of <see cref="WinStationClass.DisallowAutoReconnect"/>. Its name says that true forbids the client
    /// to reconnect by itself, and the text of the protocol that it allows it.
    /// </summary>
    public async Task<bool> GetDisallowAutoReconnectAsync(
        int sessionId, CancellationToken cancellationToken = default)
    {
        // One byte here, a BOOLEAN, and four when it is set, a BOOL.
        var (answer, _) = await QueryAsync(
            sessionId, WinStationClass.DisallowAutoReconnect, new byte[1], cancellationToken).ConfigureAwait(false);
        return answer.Length > 0
            ? answer[0] != 0
            : throw new WireFormatException("no value for WinStationDisallowAutoReconnect");
    }

    /// <summary>
    /// Sets <see cref="WinStationClass.DisallowAutoReconnect"/>, for a caller that runs as SYSTEM: see
    /// <see cref="GetDisallowAutoReconnectAsync"/>.
    /// </summary>
    public Task SetDisallowAutoReconnectAsync(
        int sessionId, bool value, CancellationToken cancellationToken = default) =>
        SetNumberAsync(sessionId, WinStationClass.DisallowAutoReconnect, value ? 1u : 0, cancellationToken);

    /// <summary>
    /// The session to which a server of a load balancing cluster sent the client; null without a redirection.
    /// </summary>
    public async Task<int?> GetLoadBalanceTargetAsync(int sessionId, CancellationToken cancellationToken = default) =>
        ToSessionId(await QueryNumberAsync(
            sessionId, WinStationClass.LoadBalanceSessionTarget, cancellationToken).ConfigureAwait(false));

    /// <summary>The temporary session from which a session was reconnected; null if there was none.</summary>
    public async Task<int?> GetReconnectedFromIdAsync(int sessionId, CancellationToken cancellationToken = default) =>
        ToSessionId(await QueryNumberAsync(
            sessionId, WinStationClass.ReconnectedFromId, cancellationToken).ConfigureAwait(false));

    /// <summary>The effects that the server allows, whose bits are not documented.</summary>
    public Task<uint> GetEffectsPolicyAsync(int sessionId, CancellationToken cancellationToken = default) =>
        QueryNumberAsync(sessionId, WinStationClass.EffectsPolicy, cancellationToken);

    public async Task<SessionType> GetSessionTypeAsync(int sessionId, CancellationToken cancellationToken = default) =>
        (SessionType)await QueryNumberAsync(sessionId, WinStationClass.Type, cancellationToken).ConfigureAwait(false);

    /// <summary>The ID that ties the events of a session together, on newer servers.</summary>
    public async Task<Guid> GetActivityIdAsync(int sessionId, CancellationToken cancellationToken = default)
    {
        const int Size = 16;
        var answer = await QueryAsync(sessionId, WinStationClass.ActivityId, Size, cancellationToken)
            .ConfigureAwait(false);
        return new Guid(Structure.Take(answer, Size, nameof(WinStationClass.ActivityId)));
    }

    /// <summary>Starts or stops the traces of a session, or of the server.</summary>
    public Task SetTraceAsync(
        int sessionId, TraceSettings trace, bool system = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(trace);
        return SetInformationAsync(
            sessionId, system ? WinStationClass.SystemTrace : WinStationClass.Trace, trace.Encode(), cancellationToken);
    }

    /// <summary>Plays a sound in a session.</summary>
    /// <param name="sessionId">The session.</param>
    /// <param name="type">The sound, as for <c>MessageBeep</c>.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task BeepAsync(int sessionId, uint type = 0, CancellationToken cancellationToken = default) =>
        SetNumberAsync(sessionId, WinStationClass.Beep, type, cancellationToken);

    /// <summary>Sends CTRL+ALT+DEL to the logon of a session.</summary>
    public Task SendSecureAttentionAsync(int sessionId, CancellationToken cancellationToken = default) =>
        SetNumberAsync(sessionId, WinStationClass.NtSecurity, 0, cancellationToken);

    /// <summary>Sends data to the client of a session.</summary>
    public Task SendClientDataAsync(int sessionId, ClientData data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(data);
        return SetInformationAsync(sessionId, WinStationClass.ClientData, data.Encode(), cancellationToken);
    }

    /// <summary><c>(ULONG)-1</c> is no session.</summary>
    private static int? ToSessionId(uint value) => value == uint.MaxValue ? null : (int)value;

    /// <summary>The whole buffer of the answer, and the length that the server gives to its data.</summary>
    private Task<(byte[] Buffer, uint Length)> QueryAsync(
        int sessionId, WinStationClass infoClass, byte[] buffer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        return WithServerAsync(
            async server =>
            {
                while (true)
                {
                    var request = (server, (uint)sessionId, (uint)infoClass, buffer);
                    var (status, answer, length, isOk) = await Rpc
                        .CallAsync(WinStation.QueryInformation, request, cancellationToken).ConfigureAwait(false);
                    if (!isOk
                        && status is StatusBufferTooSmall or InsufficientBuffer
                        && length > buffer.Length
                        && length <= WinStation.MaxBuffer)
                    {
                        // The buffer grows each time, and has a limit, so this ends.
                        Array.Resize(ref buffer, (int)length);
                        continue;
                    }

                    Check(WinStation.QueryInformation.Name, status, isOk);
                    return (answer ?? [], length);
                }
            },
            cancellationToken);
    }

    private async Task<byte[]> QueryAsync(
        int sessionId, WinStationClass infoClass, int size, CancellationToken cancellationToken) =>
        (await QueryAsync(sessionId, infoClass, new byte[size], cancellationToken).ConfigureAwait(false)).Buffer;

    /// <summary>The structure behind a <c>VARDATA_WIRE</c>, which the request already has.</summary>
    private async Task<byte[]> QueryVariableAsync(
        int sessionId, WinStationClass infoClass, int size, string name, CancellationToken cancellationToken)
    {
        var request = VariableData.Wrap(new byte[size]);
        var (answer, _) = await QueryAsync(sessionId, infoClass, request, cancellationToken).ConfigureAwait(false);
        return VariableData.Take(answer, 0, name).ToArray();
    }

    private async Task<uint> QueryNumberAsync(
        int sessionId, WinStationClass infoClass, CancellationToken cancellationToken)
    {
        var answer = await QueryAsync(sessionId, infoClass, sizeof(uint), cancellationToken).ConfigureAwait(false);
        return BinaryPrimitives.ReadUInt32LittleEndian(Structure.Take(answer, sizeof(uint), infoClass.ToString()));
    }

    private Task SetNumberAsync(
        int sessionId, WinStationClass infoClass, uint value, CancellationToken cancellationToken)
    {
        var buffer = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, value);
        return SetInformationAsync(sessionId, infoClass, buffer, cancellationToken);
    }
}
