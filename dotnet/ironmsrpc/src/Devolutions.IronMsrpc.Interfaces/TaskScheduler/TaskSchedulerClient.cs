using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Interfaces.TaskScheduler;

/// <summary>The last run of a task.</summary>
/// <param name="Time">When it started, in the local time of the server.</param>
/// <param name="ReturnCode">The exit code of the last run that ended.</param>
public sealed record TaskLastRun(DateTime Time, uint ReturnCode);

/// <summary>Whether a task is enabled, and its state.</summary>
public sealed record TaskStatusInfo(bool IsEnabled, TaskState State);

/// <summary>
/// The server found the definition of a task invalid. The message says where, and <see cref="ErrorInfo"/> what: it is
/// not in the message because a command line may hold a secret.
/// </summary>
public sealed class TaskXmlException(uint status, TaskXmlErrorInfo errorInfo) : RpcException(
    RpcError.Status,
    $"{TaskSchedulerService.RegisterTask.Name} failed with status 0x{status:X8} at line {errorInfo.Line}, "
        + $"column {errorInfo.Column} of the definition of the task",
    status)
{
    public TaskXmlErrorInfo ErrorInfo { get; } = errorInfo;
}

/// <summary>
/// The scheduled tasks of a server, on a connection bound to <see cref="TaskSchedulerService.Interface"/>. The path of
/// a task or a folder starts with <c>\</c>, which is the root folder.
/// </summary>
/// <remarks>
/// No password can be given for the account of a task: use a service account, a group, S4U or the interactive token.
/// </remarks>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class TaskSchedulerClient(RpcClient rpc)
{
    /// <summary>How many names an enumeration asks for at once.</summary>
    private const uint RequestedNames = 256;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The highest version of the protocol that the server supports, such as 1.6.</summary>
    public async Task<Version> GetHighestVersionAsync(CancellationToken cancellationToken = default)
    {
        var (version, status) = await Rpc.CallAsync(TaskSchedulerService.HighestVersion, default, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(TaskSchedulerService.HighestVersion.Name, status);
        return new Version((int)(version >> 16), (int)(version & 0xFFFF));
    }

    /// <summary>The names of the folders in the folder <paramref name="path"/>.</summary>
    public Task<IReadOnlyList<string>> GetFoldersAsync(
        string path = @"\", CancellationToken cancellationToken = default) =>
        EnumerateAsync(TaskSchedulerService.EnumFolders, path, 0, cancellationToken);

    /// <summary>The names of the tasks in the folder <paramref name="path"/>.</summary>
    public Task<IReadOnlyList<string>> GetTasksAsync(
        string path = @"\", bool includeHidden = false, CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            TaskSchedulerService.EnumTasks,
            path,
            includeHidden ? TaskSchedulerService.EnumHidden : 0,
            cancellationToken);

    /// <summary>The definition of a task.</summary>
    public async Task<TaskDefinition> GetTaskAsync(string path, CancellationToken cancellationToken = default) =>
        TaskDefinition.Parse(await GetTaskXmlAsync(path, cancellationToken).ConfigureAwait(false));

    /// <summary>The definition of a task, as the server gives it.</summary>
    public async Task<string> GetTaskXmlAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var (xml, status) = await Rpc.CallAsync(TaskSchedulerService.RetrieveTask, (path, "", 0u), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(TaskSchedulerService.RetrieveTask.Name, status);
        return xml ?? throw new WireFormatException($"{TaskSchedulerService.RetrieveTask.Name} returned no task");
    }

    /// <summary>The last run of a task; null if it never ran.</summary>
    public async Task<TaskLastRun?> GetLastRunAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var (time, returnCode, status) = await Rpc
            .CallAsync(TaskSchedulerService.GetLastRunInfo, path, cancellationToken).ConfigureAwait(false);
        if (status == TaskSchedulerError.TaskHasNotRun)
        {
            return null;
        }

        RpcException.ThrowIfFailed(TaskSchedulerService.GetLastRunInfo.Name, status);
        if (time == new SystemTime())
        {
            return null;
        }

        return new TaskLastRun(
            time.ToDateTime(DateTimeKind.Unspecified)
                ?? throw new WireFormatException($"{TaskSchedulerService.GetLastRunInfo.Name} returned no valid date"),
            returnCode);
    }

    public async Task<TaskStatusInfo> GetStatusAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var (isEnabled, state, status) = await Rpc
            .CallAsync(TaskSchedulerService.GetTaskInfo, (path, TaskSchedulerService.FlagState), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(TaskSchedulerService.GetTaskInfo.Name, status);
        return new TaskStatusInfo(isEnabled, (TaskState)state);
    }

    /// <summary>Registers a task: see the overload that takes its XML.</summary>
    public Task<string> RegisterTaskAsync(
        string? path,
        TaskDefinition definition,
        TaskRegisterFlags flags = TaskRegisterFlags.Create,
        TaskLogonType logonType = TaskLogonType.None,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        return RegisterTaskAsync(path, definition.ToXml(), flags, logonType, cancellationToken);
    }

    /// <summary>
    /// Registers, updates or only validates a task. One that is registered with a reservation (some of its triggers
    /// failed, or its account may not log on as a batch job) is registered.
    /// </summary>
    /// <param name="path">The path of the task; null to let the server choose it.</param>
    /// <param name="xml">The definition.</param>
    /// <param name="flags">What to do.</param>
    /// <param name="logonType">How the account of the task logs on.</param>
    /// <param name="cancellationToken">Cancels the call; the task may be registered then.</param>
    /// <returns>The path of the task.</returns>
    /// <exception cref="TaskXmlException">The definition is invalid.</exception>
    public Task<string> RegisterTaskAsync(
        string? path,
        string xml,
        TaskRegisterFlags flags = TaskRegisterFlags.Create,
        TaskLogonType logonType = TaskLogonType.None,
        CancellationToken cancellationToken = default) =>
        RegisterAsync(path, xml, flags, logonType, null, cancellationToken);

    /// <summary>
    /// Registers a task that runs as an account with its password, which the server stores: see the overload without them.
    /// The protocol does not encrypt the password.
    /// </summary>
    /// <param name="path">The path of the task; null to let the server choose it.</param>
    /// <param name="xml">The definition.</param>
    /// <param name="user">The account, such as <c>DOMAIN\user</c> or <c>user@domain</c>.</param>
    /// <param name="password">Its password.</param>
    /// <param name="flags">What to do.</param>
    /// <param name="logonType">
    /// <see cref="TaskLogonType.Password"/> or <see cref="TaskLogonType.InteractiveTokenOrPassword"/>.
    /// </param>
    /// <param name="cancellationToken">Cancels the call; the task may be registered then.</param>
    /// <returns>The path of the task.</returns>
    /// <exception cref="TaskXmlException">The definition is invalid.</exception>
    /// <exception cref="InvalidOperationException">
    /// The connection does not have <see cref="AuthLevel.PacketPrivacy"/>; nothing is sent.
    /// </exception>
    public Task<string> RegisterTaskAsync(
        string? path,
        string xml,
        string user,
        string password,
        TaskRegisterFlags flags = TaskRegisterFlags.Create,
        TaskLogonType logonType = TaskLogonType.Password,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(password);
        if (Rpc.AuthLevel != AuthLevel.PacketPrivacy)
        {
            throw new InvalidOperationException(
                $"the password of a task is only sent with {AuthLevel.PacketPrivacy}, not {Rpc.AuthLevel}");
        }

        if (user.Contains('\0') || password.Contains('\0'))
        {
            throw new ArgumentException("the user or the password of the task has a NUL");
        }

        TaskUserCredential[] credentials = [new() { UserId = user, Password = password }];
        return RegisterAsync(path, xml, flags, logonType, credentials, cancellationToken);
    }

    private async Task<string> RegisterAsync(
        string? path,
        string xml,
        TaskRegisterFlags flags,
        TaskLogonType logonType,
        TaskUserCredential[]? credentials,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(xml);
        var (actualPath, errorInfo, status) = await Rpc.CallAsync(
            TaskSchedulerService.RegisterTask,
            (path, xml, (uint)flags, null, (uint)logonType, (uint)(credentials?.Length ?? 0), credentials),
            cancellationToken).ConfigureAwait(false);

        // SCHED_S_SOME_TRIGGERS_FAILED and SCHED_S_BATCH_LOGON_PROBLEM are successes.
        if ((int)status < 0)
        {
            throw errorInfo is null
                ? new RpcException(
                    RpcError.Status,
                    $"{TaskSchedulerService.RegisterTask.Name} failed with status 0x{status:X8}",
                    status)
                : new TaskXmlException(status, errorInfo);
        }

        // Only validated, the task has no path yet: the server may return none (MS-TSCH 3.2.5.4.2).
        if (actualPath is null && flags.HasFlag(TaskRegisterFlags.ValidateOnly))
        {
            return path ?? "";
        }

        return actualPath
            ?? throw new WireFormatException($"{TaskSchedulerService.RegisterTask.Name} returned no path");
    }

    /// <summary>Starts a task now.</summary>
    /// <param name="path">The task.</param>
    /// <param name="arguments">What replaces <c>$(Arg0)</c> and the next ones in its actions.</param>
    /// <param name="flags">How to run it.</param>
    /// <param name="sessionId">The session, with <see cref="TaskRunFlags.UseSessionId"/>.</param>
    /// <param name="user">
    /// The account to run it as, or its SID with <see cref="TaskRunFlags.UserSid"/>; null for that of the task.
    /// </param>
    /// <param name="cancellationToken">Cancels the call; the task may run then.</param>
    /// <returns>The instance of the task.</returns>
    public async Task<Guid> RunAsync(
        string path,
        IReadOnlyCollection<string>? arguments = null,
        TaskRunFlags flags = TaskRunFlags.None,
        uint sessionId = 0,
        string? user = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        string[]? values = arguments is { Count: > 0 } ? [.. arguments] : null;
        var (instance, status) = await Rpc.CallAsync(
            TaskSchedulerService.Run,
            (path, (uint)(values?.Length ?? 0), values, (uint)flags, sessionId, user),
            cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(TaskSchedulerService.Run.Name, status);
        return instance;
    }

    /// <summary>Enables or disables a task.</summary>
    public async Task SetEnabledAsync(string path, bool isEnabled, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var status = await Rpc.CallAsync(TaskSchedulerService.EnableTask, (path, isEnabled), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(TaskSchedulerService.EnableTask.Name, status);
    }

    /// <summary>
    /// Creates a folder, with the security of its parent. <see cref="DeleteAsync"/> removes it once it is empty.
    /// </summary>
    public async Task CreateFolderAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var status = await Rpc.CallAsync(TaskSchedulerService.CreateFolder, (path, null, 0u), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(TaskSchedulerService.CreateFolder.Name, status);
    }

    /// <summary>Deletes a task or an empty folder.</summary>
    public async Task DeleteAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var status = await Rpc.CallAsync(TaskSchedulerService.Delete, (path, 0u), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(TaskSchedulerService.Delete.Name, status);
    }

    private async Task<IReadOnlyList<string>> EnumerateAsync(
        RpcOperation<
            (string, uint, uint, uint), (uint StartIndex, uint Count, string?[]? Names, uint Status)> operation,
        string path,
        uint flags,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(path);
        var names = new List<string>();
        var start = 0u;
        while (true)
        {
            var page = await Rpc.CallAsync(operation, (path, flags, start, RequestedNames), cancellationToken)
                .ConfigureAwait(false);
            var known = names.Count;
            names.AddRange((page.Names ?? []).OfType<string>());

            // The index grows by the number of names: a server that goes back would be asked for ever.
            if (page.Status == TaskSchedulerError.False && names.Count > known && page.StartIndex > start)
            {
                start = page.StartIndex;
                continue;
            }

            RpcException.ThrowIfFailed(operation.Name, page.Status);
            return names;
        }
    }
}
