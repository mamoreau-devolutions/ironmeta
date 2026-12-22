using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary><c>TS_ALL_PROCESSES_INFO_NT6</c>: a process of the server, with its user.</summary>
public sealed record ServerProcess
{
    internal static readonly NdrType<ServerProcess> Ndr = Struct<ServerProcess>()
        .Field(Unique(ProcessInformation.Ndr), p => p.Information, (p, v) => p.Information = v)
        .Field(U32, p => (uint)(p.UserSid?.Length ?? 0), (_, _) => { })
        .Field(Unique(ConformantBytes), p => p.UserSid, (p, v) => p.UserSid = v);

    public ProcessInformation? Information { get; set; }

    /// <summary>The SID of its user, in its binary form, to look up through the LSA; null if there is none.</summary>
    public byte[]? UserSid { get; set; }
}

/// <summary><c>TS_SYS_PROCESS_INFORMATION_NT6</c>: what a process is and uses. The sizes are in bytes.</summary>
public sealed record ProcessInformation
{
    internal static readonly NdrType<ProcessInformation> Ndr = Struct<ProcessInformation>()
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(U32, p => p.ThreadCount, (p, v) => p.ThreadCount = v)
        .Field(Fixed(I64, 3), _ => new long[3], (_, _) => { })
        .Field(WindowsTypes.FileTime, p => p.StartTime, (p, v) => p.StartTime = v)
        .Field(TimeSpanNdr, p => p.UserTime, (p, v) => p.UserTime = v)
        .Field(TimeSpanNdr, p => p.KernelTime, (p, v) => p.KernelTime = v)
        .Field(UnicodeString, p => p.ImageName, (p, v) => p.ImageName = v?.TrimEnd('\0'))
        .Field(I32, p => p.BasePriority, (p, v) => p.BasePriority = v)
        .Field(U32, p => p.ProcessId, (p, v) => p.ProcessId = v)
        .Field(U32, p => p.ParentProcessId, (p, v) => p.ParentProcessId = v)
        .Field(U32, p => p.HandleCount, (p, v) => p.HandleCount = v)
        .Field(I32, p => p.SessionId, (p, v) => p.SessionId = v)
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(WindowsTypes.UIntPtr, p => p.PeakVirtualSize, (p, v) => p.PeakVirtualSize = v)
        .Field(WindowsTypes.UIntPtr, p => p.VirtualSize, (p, v) => p.VirtualSize = v)
        .Field(U32, p => p.PageFaultCount, (p, v) => p.PageFaultCount = v)
        .Field(U32, p => p.PeakWorkingSetSize, (p, v) => p.PeakWorkingSetSize = v)
        .Field(U32, p => p.WorkingSetSize, (p, v) => p.WorkingSetSize = v)
        .Field(Fixed(WindowsTypes.UIntPtr, 4), p => p.PoolQuotas, (p, v) => p.PoolQuotas = v)
        .Field(WindowsTypes.UIntPtr, p => p.PageFileUsage, (p, v) => p.PageFileUsage = v)
        .Field(WindowsTypes.UIntPtr, p => p.PeakPageFileUsage, (p, v) => p.PeakPageFileUsage = v)
        .Field(WindowsTypes.UIntPtr, p => p.PrivatePageCount, (p, v) => p.PrivatePageCount = v);

    /// <summary>
    /// The name of its image, without a path; null for the idle process. Windows counts the NUL that ends it, which is not kept.
    /// </summary>
    public string? ImageName { get; set; }

    public uint ProcessId { get; set; }

    public uint ParentProcessId { get; set; }

    public int SessionId { get; set; }

    /// <summary>In UTC.</summary>
    public DateTime? StartTime { get; set; }

    public TimeSpan UserTime { get; set; }

    public TimeSpan KernelTime { get; set; }

    public int BasePriority { get; set; }

    public uint ThreadCount { get; set; }

    public uint HandleCount { get; set; }

    public ulong PeakVirtualSize { get; set; }

    public ulong VirtualSize { get; set; }

    public uint PageFaultCount { get; set; }

    public uint PeakWorkingSetSize { get; set; }

    public uint WorkingSetSize { get; set; }

    /// <summary>The peak and current quotas of the paged pool, then of the non-paged one.</summary>
    public ulong[] PoolQuotas { get; set; } = new ulong[4];

    public ulong PageFileUsage { get; set; }

    public ulong PeakPageFileUsage { get; set; }

    public ulong PrivatePageCount { get; set; }

    private static NdrType<TimeSpan> TimeSpanNdr => Map(I64, (TimeSpan v) => v.Ticks, v => new TimeSpan(v));
}

/// <summary>
/// The operations of the legacy interface <c>IcaApi</c> (MS-TSTS 3.7), on the named pipe <see cref="Pipe"/>. They return a
/// Boolean, and an NTSTATUS in front.
/// </summary>
public static class WinStation
{
    public const string Pipe = "Ctx_WinStation_API_service";

    public static readonly SyntaxId Interface = new("5ca4a760-ebb1-11cf-8611-00a0245420ed", 1, 0);

    public static readonly RpcOperation<ValueTuple, (uint Status, ContextHandle Server, bool IsOk)> OpenServer =
        new(Interface, 0, "RpcWinStationOpenServer", Parameters(), Parameters(U32, ContextHandle.Ndr, Bool));

    public static readonly RpcOperation<ContextHandle, (uint Status, bool IsOk)> CloseServer =
        new(Interface, 1, "RpcWinStationCloseServer", Parameters(ContextHandle.Ndr), Parameters(U32, Bool));

    public static readonly RpcOperation<
        (ContextHandle Server, uint ClientSessionId, uint Flags), (uint Status, bool IsOk)> ShutdownSystem =
        new(
            Interface,
            15,
            "RpcWinStationShutdownSystem",
            Parameters(ContextHandle.Ndr, U32, U32),
            Parameters(U32, Bool));

    public static readonly RpcOperation<
        (ContextHandle Server, uint ProcessId, uint ExitCode), (uint Status, bool IsOk)> TerminateProcess =
        new(
            Interface,
            37,
            "RpcWinStationTerminateProcess",
            Parameters(ContextHandle.Ndr, U32, U32),
            Parameters(U32, Bool));

    public static readonly RpcOperation<
        (ContextHandle Server, uint Level, uint Count),
        (uint Status, uint Count, ServerProcess[]? Processes, bool IsOk)> GetAllProcesses =
        new(
            Interface,
            70,
            "RpcWinStationGetAllProcesses_NT6",
            Parameters(ContextHandle.Ndr, U32, U32),
            Parameters(U32, U32, Unique(Conformant(ServerProcess.Ndr)), Bool));
}

/// <summary>What <see cref="WinStationClient.ShutdownAsync"/> does (<c>WSD_*</c>).</summary>
[Flags]
public enum ShutdownActions : uint
{
    /// <summary>Logs off all the sessions.</summary>
    Logoff = 1,
    Shutdown = 2,
    Reboot = 4,
    PowerOff = 8,
}

/// <summary>
/// The processes of a server, and its shutdown, on a connection bound to <see cref="WinStation.Interface"/>.
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class WinStationClient(RpcClient rpc)
{
    /// <summary>The largest count the interface allows.</summary>
    private const uint MaxProcesses = 0x8000;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The processes of all the sessions, as far as the caller may see them.</summary>
    public Task<IReadOnlyList<ServerProcess>> GetProcessesAsync(CancellationToken cancellationToken = default) =>
        WithServerAsync<IReadOnlyList<ServerProcess>>(
            async server =>
            {
                var response = await Rpc
                    .CallAsync(WinStation.GetAllProcesses, (server, 0u, MaxProcesses), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.GetAllProcesses.Name, response.Status, response.IsOk);
                return response.Processes ?? [];
            },
            cancellationToken);

    public Task TerminateProcessAsync(
        uint processId, uint exitCode = 1, CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var (status, isOk) = await Rpc
                    .CallAsync(WinStation.TerminateProcess, (server, processId, exitCode), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.TerminateProcess.Name, status, isOk);
                return true;
            },
            cancellationToken);

    /// <summary>Shuts down or restarts the server at once.</summary>
    public Task ShutdownAsync(ShutdownActions actions, CancellationToken cancellationToken = default) =>
        WithServerAsync(
            async server =>
            {
                var (status, isOk) = await Rpc
                    .CallAsync(WinStation.ShutdownSystem, (server, uint.MaxValue, (uint)actions), cancellationToken)
                    .ConfigureAwait(false);
                Check(WinStation.ShutdownSystem.Name, status, isOk);
                return true;
            },
            cancellationToken);

    private static void Check(string operation, uint status, bool isOk)
    {
        if (!isOk)
        {
            throw new RpcException(RpcError.Status, $"{operation} failed with status 0x{status:X8}", status);
        }
    }

    private async Task<T> WithServerAsync<T>(Func<ContextHandle, Task<T>> action, CancellationToken cancellationToken)
    {
        var (status, server, isOk) = await Rpc.CallAsync(WinStation.OpenServer, default, cancellationToken)
            .ConfigureAwait(false);
        Check(WinStation.OpenServer.Name, status, isOk);
        try
        {
            return await action(server).ConfigureAwait(false);
        }
        finally
        {
            await Rpc.CloseAsync(WinStation.CloseServer, server).ConfigureAwait(false);
        }
    }
}
