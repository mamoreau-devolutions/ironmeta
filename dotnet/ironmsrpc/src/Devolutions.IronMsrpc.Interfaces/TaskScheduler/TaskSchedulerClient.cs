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

/// <summary>A task with what the server knows of it.</summary>
/// <param name="Path">Its path.</param>
/// <param name="Xml">Its definition, for <see cref="TaskDefinition.Parse"/>.</param>
/// <param name="Status">Whether it is enabled, and its state.</param>
/// <param name="NextRun">
/// When it is due next, in the local time of the server; null if no time starts it, or not any more.
/// </param>
/// <param name="LastRun">Its last run; null if it never ran.</param>
public sealed record TaskOverview(
    string Path, string Xml, TaskStatusInfo Status, DateTime? NextRun, TaskLastRun? LastRun);

/// <summary>A task or a folder that the server did not show.</summary>
public sealed record TaskFailure(string Path, RpcException Error);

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
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class TaskSchedulerClient(RpcClient rpc)
{
    /// <summary>How many names an enumeration asks for at once.</summary>
    private const uint RequestedNames = 256;

    /// <summary>
    /// The most names of an enumeration, and folders of a tree: a server could otherwise go on for ever.
    /// </summary>
    private const int MaxEntries = 1 << 20;

    /// <summary>The deepest folder of a tree. A path of Windows has no room for as many.</summary>
    private const int MaxDepth = 128;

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

    /// <summary>
    /// When a task is due: the first <paramref name="maximum"/> times from <paramref name="start"/> to
    /// <paramref name="end"/>, or from the first and to the last without them. All are in the local time of the server.
    /// Empty for a task that no time starts.
    /// </summary>
    public async Task<IReadOnlyList<DateTime>> GetScheduledRunsAsync(
        string path,
        DateTime? start,
        DateTime? end,
        int maximum,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximum);
        var from = start is { } s ? SystemTime.FromDateTime(s) : null;
        var to = end is { } e ? SystemTime.FromDateTime(e) : null;
        var (_, times, status) = await Rpc
            .CallAsync(TaskSchedulerService.ScheduledRuntimes, (path, from, to, 0u, (uint)maximum), cancellationToken)
            .ConfigureAwait(false);
        if (status is TaskSchedulerError.NoMoreRuns or TaskSchedulerError.NotScheduled)
        {
            return [];
        }

        // There may be more than the maximum.
        if (status != TaskSchedulerError.False)
        {
            RpcException.ThrowIfFailed(TaskSchedulerService.ScheduledRuntimes.Name, status);
        }

        return
        [
            .. (times ?? []).Select(t => t.ToDateTime(DateTimeKind.Unspecified)
                ?? throw new WireFormatException(
                    $"{TaskSchedulerService.ScheduledRuntimes.Name} returned no valid date")),
        ];
    }

    /// <summary>
    /// The next time that a task is due after <paramref name="now"/>, which is in the local time of the server like the
    /// result; null if there is none.
    /// </summary>
    public async Task<DateTime?> GetNextRunAsync(
        string path, DateTime now, CancellationToken cancellationToken = default)
    {
        var runs = await GetScheduledRunsAsync(path, now, null, 1, cancellationToken).ConfigureAwait(false);
        return runs is [var next, ..] ? next : null;
    }

    /// <summary>
    /// All the tasks in the folder <paramref name="path"/> and the folders under it, with their definition, status and
    /// runs. It makes several calls for each task.
    /// </summary>
    /// <param name="now">The local time of the server, for the next runs.</param>
    /// <param name="path">The folder.</param>
    /// <param name="includeHidden">Whether to list hidden tasks too.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    /// <returns>
    /// The tasks, and the tasks and folders that the caller may not read or that were deleted meanwhile.
    /// </returns>
    public async Task<(IReadOnlyList<TaskOverview> Tasks, IReadOnlyList<TaskFailure> Failures)> GetAllTasksAsync(
        DateTime now,
        string path = @"\",
        bool includeHidden = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var tasks = new List<TaskOverview>();
        var failures = await WalkAsync(path, includeHidden, VisitAsync, cancellationToken).ConfigureAwait(false);
        return (tasks, failures);

        async Task VisitAsync(string task, List<TaskFailure> refused)
        {
            if (await TryAsync(task, () => GetOverviewAsync(task, now, cancellationToken), refused)
                    .ConfigureAwait(false) is { } overview)
            {
                tasks.Add(overview);
            }
        }
    }

    /// <summary>
    /// The paths of all the tasks in the folder <paramref name="path"/> and the folders under it, and the folders that the
    /// server did not show.
    /// </summary>
    public async Task<(IReadOnlyList<string> Paths, IReadOnlyList<TaskFailure> Failures)> GetAllTaskPathsAsync(
        string path = @"\", bool includeHidden = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var paths = new List<string>();
        var failures = await WalkAsync(path, includeHidden, Add, cancellationToken).ConfigureAwait(false);
        return (paths, failures);

        Task Add(string task, List<TaskFailure> refused)
        {
            paths.Add(task);
            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// Visits every task in a folder and the folders under it, and returns what the server did not show.
    /// </summary>
    private async Task<List<TaskFailure>> WalkAsync(
        string path,
        bool includeHidden,
        Func<string, List<TaskFailure>, Task> visit,
        CancellationToken cancellationToken)
    {
        var failures = new List<TaskFailure>();
        var folders = new Stack<(string Path, int Depth)>([(path, 0)]);
        var count = 0;
        while (folders.TryPop(out var next))
        {
            var (folder, depth) = next;
            var prefix = folder.TrimEnd('\\');
            var children = await TryAsync(folder, () => GetFoldersAsync(folder, cancellationToken), failures)
                .ConfigureAwait(false);
            foreach (var child in (children ?? []).Reverse())
            {
                if (depth == MaxDepth)
                {
                    throw new WireFormatException($"folders more than {MaxDepth} deep");
                }

                folders.Push((PathOf(prefix, child), depth + 1));
            }

            var names = await TryAsync(folder, () => GetTasksAsync(folder, includeHidden, cancellationToken), failures)
                .ConfigureAwait(false);
            foreach (var name in names ?? [])
            {
                await visit(PathOf(prefix, name), failures).ConfigureAwait(false);
            }
        }

        return failures;

        string PathOf(string folder, string name)
        {
            // Each name is one level: with others, the server could lead the walk in circles.
            if (name.Length == 0 || name.Contains('\\'))
            {
                throw new WireFormatException("a task or a folder with an invalid name");
            }

            return ++count <= MaxEntries
                ? $@"{folder}\{name}"
                : throw new WireFormatException($"more than {MaxEntries} tasks and folders");
        }
    }

    /// <summary>
    /// Null for a refusal by the server, which goes to <paramref name="failures"/>: a connection that ended is an error of all
    /// of it.
    /// </summary>
    private static async Task<T?> TryAsync<T>(string about, Func<Task<T>> call, List<TaskFailure> failures)
        where T : class
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (RpcException e) when (e.Error is RpcError.Status or RpcError.Fault)
        {
            failures.Add(new TaskFailure(about, e));
            return null;
        }
    }

    private async Task<TaskOverview> GetOverviewAsync(
        string path, DateTime now, CancellationToken cancellationToken) =>
        new(
            path,
            await GetTaskXmlAsync(path, cancellationToken).ConfigureAwait(false),
            await GetStatusAsync(path, cancellationToken).ConfigureAwait(false),
            await GetNextRunAsync(path, now, cancellationToken).ConfigureAwait(false),
            await GetLastRunAsync(path, cancellationToken).ConfigureAwait(false));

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
            if (names.Count > MaxEntries)
            {
                throw new WireFormatException($"{operation.Name} did not end after {MaxEntries} entries");
            }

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
