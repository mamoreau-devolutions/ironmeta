namespace Devolutions.IronWmi;

/// <summary>What a notification of the file server resource manager does.</summary>
public enum FileNotificationKind
{
    /// <summary>Writes an event to the log: <see cref="FileNotification.EventLevel"/>, <see cref="FileNotification.Body"/>.</summary>
    Event = 1,

    /// <summary>
    /// Sends a mail: <see cref="FileNotification.MailTo"/>, <see cref="FileNotification.Subject"/> and
    /// <see cref="FileNotification.Body"/>.
    /// </summary>
    Mail = 2,

    /// <summary>Runs a program on the server: <see cref="FileNotification.Command"/>.</summary>
    Command = 3,

    /// <summary>
    /// Makes storage reports, <see cref="FileNotification.Reports"/>, and sends them to <see cref="FileNotification.MailTo"/>, if
    /// any.
    /// </summary>
    Report = 4,
}

public enum FileEventLevel
{
    Information = 1,
    Warning = 2,
    Error = 3,
}

/// <summary>The account of a program that a notification runs.</summary>
public enum FileCommandAccount
{
    NetworkService = 1,
    LocalService = 2,

    /// <summary>It may do anything on the server.</summary>
    LocalSystem = 3,
}

/// <summary>
/// What the server does when a threshold is reached or a file is refused: <c>MSFT_FSRMAction</c>.
/// </summary>
/// <remarks>The texts can have variables, such as <c>[Quota Path]</c>. The addresses are separated by semicolons.</remarks>
public sealed record FileNotification
{
    public required FileNotificationKind Kind { get; init; }

    /// <summary>
    /// How long it takes at least until the same comes again, in minutes. Null for the default of the server.
    /// </summary>
    public TimeSpan? Interval { get; init; }

    public string MailTo { get; init; } = "";

    public string MailCopy { get; init; } = "";

    public string MailBlindCopy { get; init; } = "";

    public string Subject { get; init; } = "";

    /// <summary>The text of a mail or an event.</summary>
    public string Body { get; init; } = "";

    public FileEventLevel EventLevel { get; init; } = FileEventLevel.Warning;

    /// <summary>A program on the server.</summary>
    public string Command { get; init; } = "";

    public string Arguments { get; init; } = "";

    public string WorkingDirectory { get; init; } = "";

    public FileCommandAccount Account { get; init; } = FileCommandAccount.NetworkService;

    /// <summary>How long the program may run, in minutes. Null for no limit.</summary>
    public TimeSpan? TimeLimit { get; init; }

    /// <summary>Whether the errors of the program are written to the log.</summary>
    public bool LogsErrors { get; init; }

    public IReadOnlyList<StorageReportKind> Reports { get; init; } = [];

    internal static IReadOnlyList<FileNotification> ReadAll(WmiRow row, string name) =>
        [.. row.GetArray<WmiRow>(name).Select(From)];

    private static FileNotification From(WmiRow row) => new()
    {
        Kind = (FileNotificationKind)(row.GetValue<int>("Type") ?? 0),
        Interval = row.GetValue<int>("RunLimitInterval") is { } interval and >= 0 ? TimeSpan.FromMinutes(interval) : null,
        MailTo = row.GetString("MailTo") ?? "",
        MailCopy = row.GetString("MailCC") ?? "",
        MailBlindCopy = row.GetString("MailBCC") ?? "",
        Subject = row.GetString("Subject") ?? "",
        Body = row.GetString("Body") ?? "",
        EventLevel = row.GetValue<int>("EventType") is { } level and >= 1 and <= 3
            ? (FileEventLevel)level
            : FileEventLevel.Information,
        Command = row.GetString("Command") ?? "",
        Arguments = row.GetString("CommandParameters") ?? "",
        WorkingDirectory = row.GetString("WorkingDirectory") ?? "",
        Account = row.GetValue<int>("SecurityLevel") is { } account and >= 1 and <= 3
            ? (FileCommandAccount)account
            : FileCommandAccount.NetworkService,
        TimeLimit = row.GetValue<int>("KillTimeOut") is { } limit and > 0 ? TimeSpan.FromMinutes(limit) : null,
        LogsErrors = row.GetValue<bool>("ShouldLogError") ?? false,
        Reports = FileResourceManager.Enums<StorageReportKind>(row, "ReportTypes"),
    };
}

/// <summary>A part of a quota at which something happens: <c>MSFT_FSRMQuotaThreshold</c>.</summary>
/// <param name="Percentage">Of the limit, 1 to 250.</param>
/// <param name="Notifications">What happens.</param>
public sealed record QuotaThreshold(uint Percentage, IReadOnlyList<FileNotification> Notifications)
{
    internal static IReadOnlyList<QuotaThreshold> ReadAll(WmiRow row) =>
    [
        .. row.GetArray<WmiRow>("Threshold").Select(t => new QuotaThreshold(
            t.GetValue<uint>("Percentage") ?? 0, FileNotification.ReadAll(t, "Action"))),
    ];
}

/// <summary>How much a folder can hold: <c>MSFT_FSRMQuota</c>.</summary>
/// <param name="Path">The folder.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="Limit">In octets.</param>
/// <param name="IsSoft">Whether files over the limit are still written: the quota only watches.</param>
/// <param name="IsDisabled">Whether it does nothing.</param>
/// <param name="Usage">The octets in the folder now.</param>
/// <param name="PeakUsage">The most that there were.</param>
/// <param name="Template">The name of the template that it was made of, empty for none.</param>
/// <param name="MatchesTemplate">Whether it is still like its template.</param>
/// <param name="Thresholds">When something happens.</param>
/// <param name="Row">All the properties.</param>
public sealed record FolderQuota(
    string Path,
    string Description,
    ulong Limit,
    bool IsSoft,
    bool IsDisabled,
    ulong Usage,
    ulong PeakUsage,
    string Template,
    bool MatchesTemplate,
    IReadOnlyList<QuotaThreshold> Thresholds,
    WmiRow Row)
{
    internal static FolderQuota From(WmiRow row) => new(
        row.GetString("Path") ?? "",
        row.GetString("Description") ?? "",
        row.GetValue<ulong>("Size") ?? 0,
        row.GetValue<bool>("SoftLimit") ?? false,
        row.GetValue<bool>("Disabled") ?? false,
        row.GetValue<ulong>("Usage") ?? 0,
        row.GetValue<ulong>("PeakUsage") ?? 0,
        row.GetString("Template") ?? "",
        row.GetValue<bool>("MatchesTemplate") ?? false,
        QuotaThreshold.ReadAll(row),
        row);
}

/// <summary>What quotas are made of: <c>MSFT_FSRMQuotaTemplate</c>.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="Limit">In octets.</param>
/// <param name="IsSoft">Whether files over the limit are still written.</param>
/// <param name="Thresholds">When something happens.</param>
/// <param name="Row">All the properties.</param>
public sealed record QuotaTemplate(
    string Name, string Description, ulong Limit, bool IsSoft, IReadOnlyList<QuotaThreshold> Thresholds, WmiRow Row)
{
    internal static QuotaTemplate From(WmiRow row) => new(
        row.GetString("Name") ?? "",
        row.GetString("Description") ?? "",
        row.GetValue<ulong>("Size") ?? 0,
        row.GetValue<bool>("SoftLimit") ?? false,
        QuotaThreshold.ReadAll(row),
        row);
}

/// <summary>
/// A folder whose folders each get a quota of a template, also those that come later: <c>MSFT_FSRMAutoQuota</c>.
/// </summary>
/// <param name="Path">The folder.</param>
/// <param name="Template">The name of the template.</param>
/// <param name="Limit">In octets.</param>
/// <param name="IsSoft">Whether files over the limit are still written.</param>
/// <param name="IsDisabled">Whether it does nothing.</param>
/// <param name="Thresholds">When something happens.</param>
/// <param name="Row">All the properties.</param>
public sealed record AutoQuota(
    string Path,
    string Template,
    ulong Limit,
    bool IsSoft,
    bool IsDisabled,
    IReadOnlyList<QuotaThreshold> Thresholds,
    WmiRow Row)
{
    internal static AutoQuota From(WmiRow row) => new(
        row.GetString("Path") ?? "",
        row.GetString("Template") ?? "",
        row.GetValue<ulong>("Size") ?? 0,
        row.GetValue<bool>("SoftLimit") ?? false,
        row.GetValue<bool>("Disabled") ?? false,
        QuotaThreshold.ReadAll(row),
        row);
}

/// <summary>Files by their names, such as all images: <c>MSFT_FSRMFileGroup</c>.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="Included">Such as <c>*.jpg</c>.</param>
/// <param name="Excluded">Those of <paramref name="Included"/> that are no part of it.</param>
/// <param name="Row">All the properties.</param>
public sealed record FileGroup(
    string Name, string Description, IReadOnlyList<string> Included, IReadOnlyList<string> Excluded, WmiRow Row)
{
    internal static FileGroup From(WmiRow row) => new(
        row.GetString("Name") ?? "",
        row.GetString("Description") ?? "",
        row.GetArray<string>("IncludePattern"),
        row.GetArray<string>("ExcludePattern"),
        row);
}

/// <summary>The files that a folder does not take: <c>MSFT_FSRMFileScreen</c>.</summary>
/// <param name="Path">The folder. Its folders are screened too.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="Groups">The names of the file groups that it refuses.</param>
/// <param name="IsActive">Whether it refuses files, instead of only telling about them.</param>
/// <param name="Notifications">What happens for such a file.</param>
/// <param name="Template">The name of the template that it was made of, empty for none.</param>
/// <param name="MatchesTemplate">Whether it is still like its template.</param>
/// <param name="Row">All the properties.</param>
public sealed record FileScreen(
    string Path,
    string Description,
    IReadOnlyList<string> Groups,
    bool IsActive,
    IReadOnlyList<FileNotification> Notifications,
    string Template,
    bool MatchesTemplate,
    WmiRow Row)
{
    internal static FileScreen From(WmiRow row) => new(
        row.GetString("Path") ?? "",
        row.GetString("Description") ?? "",
        row.GetArray<string>("IncludeGroup"),
        row.GetValue<bool>("Active") ?? false,
        FileNotification.ReadAll(row, "Notification"),
        row.GetString("Template") ?? "",
        row.GetValue<bool>("MatchesTemplate") ?? false,
        row);
}

/// <summary>What file screens are made of: <c>MSFT_FSRMFileScreenTemplate</c>.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="Groups">The names of the file groups that it refuses.</param>
/// <param name="IsActive">Whether it refuses files, instead of only telling about them.</param>
/// <param name="Notifications">What happens for such a file.</param>
/// <param name="Row">All the properties.</param>
public sealed record FileScreenTemplate(
    string Name,
    string Description,
    IReadOnlyList<string> Groups,
    bool IsActive,
    IReadOnlyList<FileNotification> Notifications,
    WmiRow Row)
{
    internal static FileScreenTemplate From(WmiRow row) => new(
        row.GetString("Name") ?? "",
        row.GetString("Description") ?? "",
        row.GetArray<string>("IncludeGroup"),
        row.GetValue<bool>("Active") ?? false,
        FileNotification.ReadAll(row, "Notification"),
        row);
}

/// <summary>
/// A folder that takes files that the screen of a folder above refuses: <c>MSFT_FSRMFileScreenException</c>.
/// </summary>
/// <param name="Path">The folder.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="Groups">The names of the file groups that it takes.</param>
/// <param name="Row">All the properties.</param>
public sealed record FileScreenException(string Path, string Description, IReadOnlyList<string> Groups, WmiRow Row)
{
    internal static FileScreenException From(WmiRow row) => new(
        row.GetString("Path") ?? "", row.GetString("Description") ?? "", row.GetArray<string>("IncludeGroup"), row);
}

/// <summary>What a storage report is about.</summary>
public enum StorageReportKind
{
    LargeFiles = 1,
    FilesByGroup = 2,
    LeastRecentlyUsed = 3,
    MostRecentlyUsed = 4,
    QuotaUsage = 5,
    FilesByOwner = 6,
    DuplicateFiles = 8,

    /// <summary>The files that screens refused.</summary>
    ScreenedFiles = 9,
    FilesByProperty = 10,
    FoldersByProperty = 13,
}

public enum StorageReportFormat
{
    /// <summary>HTML with scripts.</summary>
    DynamicHtml = 1,
    Html = 2,
    Text = 3,
    Csv = 4,
    Xml = 5,
}

public enum StorageReportState
{
    Idle = 1,
    Queued = 2,
    Running = 3,
}

/// <summary>When a report is made: <c>MSFT_FSRMScheduledTask</c>.</summary>
public sealed record StorageReportSchedule
{
    /// <summary>When it starts.</summary>
    public required DateTimeOffset? Time { get; init; }

    public IReadOnlyList<DayOfWeek> DaysOfWeek { get; init; } = [];

    /// <summary>1 to 31, -1 for the last. A schedule has these days or those of the week.</summary>
    public IReadOnlyList<int> DaysOfMonth { get; init; } = [];

    /// <summary>How long it may take, in hours. Null for no limit.</summary>
    public TimeSpan? TimeLimit { get; init; }

    internal static StorageReportSchedule From(WmiRow row) => new()
    {
        Time = FileResourceManager.Date(row, "Time"),
        DaysOfWeek = FileResourceManager.Enums<DayOfWeek>(row, "Weekly"),
        DaysOfMonth = row.GetArray<int>("Monthly"),
        TimeLimit = row.GetValue<int>("RunDuration") is { } hours and > 0 ? TimeSpan.FromHours(hours) : null,
    };
}

/// <summary>Storage reports that are made together: <c>MSFT_FSRMStorageReport</c>.</summary>
/// <param name="Name">Their name.</param>
/// <param name="Folders">The folders that they are about.</param>
/// <param name="Kinds">What they say.</param>
/// <param name="Formats">The files that are written of each.</param>
/// <param name="IsInteractive">Whether a person asked for them, instead of a schedule.</param>
/// <param name="MailTo">Whom they are sent to, separated by semicolons.</param>
/// <param name="Schedule">When they are made.</param>
/// <param name="State">What happens with them now.</param>
/// <param name="LastRun">When they were last made.</param>
/// <param name="LastFolder">The folder of the last ones, on the server.</param>
/// <param name="LastError">Why the last ones could not be made.</param>
/// <param name="Row">All the properties, also those of each kind, such as <c>LargeFileMinimum</c>.</param>
public sealed record StorageReport(
    string Name,
    IReadOnlyList<string> Folders,
    IReadOnlyList<StorageReportKind> Kinds,
    IReadOnlyList<StorageReportFormat> Formats,
    bool IsInteractive,
    string MailTo,
    StorageReportSchedule? Schedule,
    StorageReportState State,
    DateTimeOffset? LastRun,
    string LastFolder,
    string LastError,
    WmiRow Row)
{
    internal static StorageReport From(WmiRow row) => new(
        row.GetString("Name") ?? "",
        row.GetArray<string>("Namespace"),
        FileResourceManager.Enums<StorageReportKind>(row, "ReportType"),
        FileResourceManager.Enums<StorageReportFormat>(row, "ReportFormat"),
        row.GetValue<bool>("Interactive") ?? false,
        row.GetString("MailTo") ?? "",
        row.GetObject("Schedule") is { } schedule ? StorageReportSchedule.From(schedule) : null,
        (StorageReportState)(row.GetValue<int>("Status") ?? 0),
        FileResourceManager.Date(row, "LastRun"),
        row.GetString("LastReportPath") ?? "",
        row.GetString("LastError") ?? "",
        row);
}

/// <summary>The quotas, file screens and storage reports of a file server, over DCOM or WinRM.</summary>
/// <remarks>The server has the role of the file server resource manager. Only its administrators may read them.</remarks>
/// <param name="client">A client on the namespace <see cref="Namespace"/>.</param>
public sealed class FileResourceManager(IWmiRowClient client)
{
    /// <summary>The namespace of WMI that the client has to be on.</summary>
    public const string Namespace = @"root\Microsoft\Windows\FSRM";

    private const string QuotaClass = "MSFT_FSRMQuota";
    private const string QuotaTemplateClass = "MSFT_FSRMQuotaTemplate";
    private const string AutoQuotaClass = "MSFT_FSRMAutoQuota";
    private const string FileGroupClass = "MSFT_FSRMFileGroup";
    private const string FileScreenClass = "MSFT_FSRMFileScreen";
    private const string FileScreenTemplateClass = "MSFT_FSRMFileScreenTemplate";
    private const string FileScreenExceptionClass = "MSFT_FSRMFileScreenException";
    private const string ReportClass = "MSFT_FSRMStorageReport";

    /// <param name="client">A client, whatever its namespace.</param>
    public FileResourceManager(WmiQueryClient client)
        : this((client ?? throw new ArgumentNullException(nameof(client))).InNamespace(Namespace))
    {
    }

    public Task<IReadOnlyList<FolderQuota>> GetQuotasAsync(CancellationToken cancellationToken = default) =>
        AllAsync(QuotaClass, FolderQuota.From, cancellationToken);

    public Task<IReadOnlyList<QuotaTemplate>> GetQuotaTemplatesAsync(CancellationToken cancellationToken = default) =>
        AllAsync(QuotaTemplateClass, QuotaTemplate.From, cancellationToken);

    public Task<IReadOnlyList<AutoQuota>> GetAutoQuotasAsync(CancellationToken cancellationToken = default) =>
        AllAsync(AutoQuotaClass, AutoQuota.From, cancellationToken);

    public Task<IReadOnlyList<FileGroup>> GetFileGroupsAsync(CancellationToken cancellationToken = default) =>
        AllAsync(FileGroupClass, FileGroup.From, cancellationToken);

    public Task<IReadOnlyList<FileScreen>> GetFileScreensAsync(CancellationToken cancellationToken = default) =>
        AllAsync(FileScreenClass, FileScreen.From, cancellationToken);

    public Task<IReadOnlyList<FileScreenTemplate>> GetFileScreenTemplatesAsync(CancellationToken cancellationToken = default) =>
        AllAsync(FileScreenTemplateClass, FileScreenTemplate.From, cancellationToken);

    public Task<IReadOnlyList<FileScreenException>> GetFileScreenExceptionsAsync(
        CancellationToken cancellationToken = default) =>
        AllAsync(FileScreenExceptionClass, FileScreenException.From, cancellationToken);

    public Task<IReadOnlyList<StorageReport>> GetReportsAsync(CancellationToken cancellationToken = default) =>
        AllAsync(ReportClass, StorageReport.From, cancellationToken);

    internal static DateTimeOffset? Date(WmiRow row, string name) =>
        row.TryGetValue(name, out var value) ? value as DateTimeOffset? : null;

    /// <summary>The numbers of an array as an enumeration, without those that it does not have.</summary>
    internal static IReadOnlyList<T> Enums<T>(WmiRow row, string name)
        where T : struct, Enum =>
        [.. row.GetArray<uint>(name).Select(n => (T)Enum.ToObject(typeof(T), n)).Where(Enum.IsDefined)];

    private async Task<IReadOnlyList<T>> AllAsync<T>(
        string className, Func<WmiRow, T> from, CancellationToken cancellationToken)
    {
        var all = new List<T>();
        await foreach (var row in client.QueryRowsAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false))
        {
            all.Add(from(row));
        }

        return all;
    }
}
