namespace Devolutions.IronMsrpc.Interfaces.TaskScheduler;

/// <summary><c>MultipleInstancesPolicy</c>: what a trigger does while the task runs.</summary>
public enum TaskInstancesPolicy
{
    /// <summary>Starts another instance.</summary>
    Parallel,

    /// <summary>Starts another instance after this one.</summary>
    Queue,

    /// <summary>Does nothing.</summary>
    IgnoreNew,

    /// <summary>Stops the instance and starts another.</summary>
    StopExisting,
}

/// <summary>How and when the task may run (MS-TSCH 2.5.4). The defaults are those of the schema.</summary>
public sealed class TaskSettings : TaskSection
{
    internal TaskSettings(TaskElement parent)
        : base(parent, "Settings")
    {
        RestartOnFailure = new TaskRestartSettings(this);
        IdleSettings = new TaskIdleSettings(this);
        NetworkSettings = new TaskNetworkSettings(this);
        MaintenanceSettings = new TaskMaintenanceSettings(this);
    }

    /// <summary>Whether a user may start the task. True by default.</summary>
    public bool? AllowStartOnDemand
    {
        get => GetBoolean("AllowStartOnDemand");
        set => SetBoolean("AllowStartOnDemand", value);
    }

    public TaskRestartSettings RestartOnFailure { get; }

    /// <summary><see cref="TaskInstancesPolicy.IgnoreNew"/> by default.</summary>
    public TaskInstancesPolicy? MultipleInstancesPolicy
    {
        get => GetEnum<TaskInstancesPolicy>("MultipleInstancesPolicy");
        set => SetEnum("MultipleInstancesPolicy", value);
    }

    /// <summary>True by default.</summary>
    public bool? DisallowStartIfOnBatteries
    {
        get => GetBoolean("DisallowStartIfOnBatteries");
        set => SetBoolean("DisallowStartIfOnBatteries", value);
    }

    /// <summary>True by default.</summary>
    public bool? StopIfGoingOnBatteries
    {
        get => GetBoolean("StopIfGoingOnBatteries");
        set => SetBoolean("StopIfGoingOnBatteries", value);
    }

    /// <summary>Whether the task may be killed at the end of its time. True by default.</summary>
    public bool? AllowHardTerminate
    {
        get => GetBoolean("AllowHardTerminate");
        set => SetBoolean("AllowHardTerminate", value);
    }

    /// <summary>Whether the task starts as soon as it can after a start that was missed. False by default.</summary>
    public bool? StartWhenAvailable
    {
        get => GetBoolean("StartWhenAvailable");
        set => SetBoolean("StartWhenAvailable", value);
    }

    public string? NetworkProfileName
    {
        get => GetText("NetworkProfileName");
        set => SetText("NetworkProfileName", value);
    }

    /// <summary>False by default.</summary>
    public bool? RunOnlyIfNetworkAvailable
    {
        get => GetBoolean("RunOnlyIfNetworkAvailable");
        set => SetBoolean("RunOnlyIfNetworkAvailable", value);
    }

    /// <summary>Whether the task wakes the computer. False by default.</summary>
    public bool? WakeToRun
    {
        get => GetBoolean("WakeToRun");
        set => SetBoolean("WakeToRun", value);
    }

    /// <summary>True by default.</summary>
    public bool? Enabled
    {
        get => GetBoolean("Enabled");
        set => SetBoolean("Enabled", value);
    }

    /// <summary>False by default.</summary>
    public bool? Hidden
    {
        get => GetBoolean("Hidden");
        set => SetBoolean("Hidden", value);
    }

    /// <summary>
    /// How long after its last trigger expired the task is deleted. It needs a trigger with an end; without this, the
    /// task is kept.
    /// </summary>
    public TimeSpan? DeleteExpiredTaskAfter
    {
        get => GetDuration("DeleteExpiredTaskAfter");
        set => SetDuration("DeleteExpiredTaskAfter", value);
    }

    public TaskIdleSettings IdleSettings { get; }

    /// <summary>The network that <see cref="RunOnlyIfNetworkAvailable"/> is about.</summary>
    public TaskNetworkSettings NetworkSettings { get; }

    /// <summary>How long the task may run. Windows takes zero for no limit, and three days by default.</summary>
    public TimeSpan? ExecutionTimeLimit
    {
        get => GetDuration("ExecutionTimeLimit");
        set => SetDuration("ExecutionTimeLimit", value);
    }

    /// <summary>From 1, the highest, to 10. 7 by default.</summary>
    public int? Priority
    {
        get => GetInt32("Priority");
        set => SetInt32("Priority", value);
    }

    /// <summary>Whether the task runs only as <see cref="IdleSettings"/> says. False by default.</summary>
    public bool? RunOnlyIfIdle
    {
        get => GetBoolean("RunOnlyIfIdle");
        set => SetBoolean("RunOnlyIfIdle", value);
    }

    /// <summary>From version 1.3. False by default.</summary>
    public bool? UseUnifiedSchedulingEngine
    {
        get => GetBoolean("UseUnifiedSchedulingEngine");
        set => SetBoolean("UseUnifiedSchedulingEngine", value);
    }

    /// <summary>From version 1.3. False by default.</summary>
    public bool? DisallowStartOnRemoteAppSession
    {
        get => GetBoolean("DisallowStartOnRemoteAppSession");
        set => SetBoolean("DisallowStartOnRemoteAppSession", value);
    }

    /// <summary>From version 1.4.</summary>
    public TaskMaintenanceSettings MaintenanceSettings { get; }

    /// <summary>From version 1.4: whether the task is disabled when the system starts. False by default.</summary>
    public bool? Volatile
    {
        get => GetBoolean("Volatile");
        set => SetBoolean("Volatile", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } =
    [
        "AllowStartOnDemand", "RestartOnFailure", "MultipleInstancesPolicy", "DisallowStartIfOnBatteries",
        "StopIfGoingOnBatteries", "AllowHardTerminate", "StartWhenAvailable", "NetworkProfileName",
        "RunOnlyIfNetworkAvailable", "WakeToRun", "Enabled", "Hidden", "DeleteExpiredTaskAfter", "IdleSettings",
        "NetworkSettings", "ExecutionTimeLimit", "Priority", "RunOnlyIfIdle", "UseUnifiedSchedulingEngine",
        "DisallowStartOnRemoteAppSession", "MaintenanceSettings", "Volatile",
    ];
}

/// <summary><c>RestartOnFailure</c>: both properties are required.</summary>
public sealed class TaskRestartSettings : TaskSection
{
    internal TaskRestartSettings(TaskElement parent)
        : base(parent, "RestartOnFailure")
    {
    }

    /// <summary>From 1 minute to 31 days.</summary>
    public TimeSpan? Interval
    {
        get => GetDuration("Interval");
        set => SetDuration("Interval", value);
    }

    /// <summary>From 1 to 255.</summary>
    public int? Count
    {
        get => GetInt32("Count");
        set => SetInt32("Count", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["Interval", "Count"];
}

/// <summary><c>IdleSettings</c>.</summary>
public sealed class TaskIdleSettings : TaskSection
{
    internal TaskIdleSettings(TaskElement parent)
        : base(parent, "IdleSettings")
    {
    }

    /// <summary>How long the computer must have been idle, of 1 minute at least.</summary>
    public TimeSpan? Duration
    {
        get => GetDuration("Duration");
        set => SetDuration("Duration", value);
    }

    /// <summary>How long the task waits for that, of 1 minute at least.</summary>
    public TimeSpan? WaitTimeout
    {
        get => GetDuration("WaitTimeout");
        set => SetDuration("WaitTimeout", value);
    }

    /// <summary>Whether the task stops when the computer is not idle any more.</summary>
    public bool? StopOnIdleEnd
    {
        get => GetBoolean("StopOnIdleEnd");
        set => SetBoolean("StopOnIdleEnd", value);
    }

    /// <summary>Whether the task starts again when the computer is idle again.</summary>
    public bool? RestartOnIdle
    {
        get => GetBoolean("RestartOnIdle");
        set => SetBoolean("RestartOnIdle", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } =
        ["Duration", "WaitTimeout", "StopOnIdleEnd", "RestartOnIdle"];
}

/// <summary><c>NetworkSettings</c>.</summary>
public sealed class TaskNetworkSettings : TaskSection
{
    internal TaskNetworkSettings(TaskElement parent)
        : base(parent, "NetworkSettings")
    {
    }

    public string? Name
    {
        get => GetText("Name");
        set => SetText("Name", value);
    }

    public Guid? Id
    {
        get => GetGuid("Id");
        set => SetGuid("Id", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["Name", "Id"];
}

/// <summary><c>MaintenanceSettings</c>: the task runs in the automatic maintenance of the system.</summary>
public sealed class TaskMaintenanceSettings : TaskSection
{
    internal TaskMaintenanceSettings(TaskElement parent)
        : base(parent, "MaintenanceSettings")
    {
    }

    /// <summary>How often the task runs, of 1 day at least. It is required.</summary>
    public TimeSpan? Period
    {
        get => GetDuration("Period");
        set => SetDuration("Period", value);
    }

    /// <summary>
    /// After how long without a run the task also runs outside of the regular maintenance. It is longer than the
    /// period.
    /// </summary>
    public TimeSpan? Deadline
    {
        get => GetDuration("Deadline");
        set => SetDuration("Deadline", value);
    }

    public bool? Exclusive
    {
        get => GetBoolean("Exclusive");
        set => SetBoolean("Exclusive", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["Period", "Deadline", "Exclusive"];
}
