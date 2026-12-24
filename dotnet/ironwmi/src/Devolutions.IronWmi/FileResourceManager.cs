using System.Globalization;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;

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

    /// <summary>How long the program may run, in minutes, if there is a limit.</summary>
    public TimeSpan? TimeLimit { get; init; }

    /// <summary>Whether the errors of the program are written to the log.</summary>
    public bool LogsErrors { get; init; }

    public IReadOnlyList<StorageReportKind> Reports { get; init; } = [];

    internal static IReadOnlyList<FileNotification> ReadAll(WmiRow row, string name) =>
        [.. row.GetArray<WmiRow>(name).Select(From)];

    /// <summary>What its kind has.</summary>
    internal IReadOnlyList<(string Name, object? Value)> Properties()
    {
        List<(string Name, object? Value)> properties = Kind switch
        {
            FileNotificationKind.Event => [("EventType", (uint)EventLevel), ("Body", Body)],
            FileNotificationKind.Mail =>
            [
                ("MailTo", MailTo), ("MailCC", MailCopy), ("MailBCC", MailBlindCopy), ("Subject", Subject), ("Body", Body),
            ],
            FileNotificationKind.Command =>
            [
                ("Command", Command),
                ("CommandParameters", Arguments),
                ("WorkingDirectory", WorkingDirectory),
                ("SecurityLevel", (uint)Account),
                ("ShouldLogError", LogsErrors),
            ],
            FileNotificationKind.Report =>
                [("ReportTypes", Reports.Select(r => (uint)r).ToArray()), ("MailTo", MailTo)],
            _ => throw new ArgumentException("the kind of a notification cannot be set"),
        };
        properties.Add(("Type", (uint)Kind));
        if (Kind == FileNotificationKind.Command && TimeLimit is { } limit)
        {
            properties.Add(("KillTimeOut", (int)Math.Ceiling(limit.TotalMinutes)));
        }

        if (Interval is { } interval)
        {
            properties.Add(("RunLimitInterval", (int)Math.Ceiling(interval.TotalMinutes)));
        }

        return properties;
    }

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
            : FileEventLevel.Warning,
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

    /// <summary>How long it may take, in hours, if there is a limit.</summary>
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

/// <summary>What to set in a quota, new or not. What is null stays, or comes from the template.</summary>
public sealed record QuotaSettings
{
    /// <summary>
    /// The name of a template to make the quota of. <see cref="FileResourceManager.ResetQuotaAsync"/> does it for one that is there.
    /// </summary>
    public string? Template { get; init; }

    public string? Description { get; init; }

    /// <summary>In octets.</summary>
    public ulong? Limit { get; init; }

    public bool? IsSoft { get; init; }

    public bool? IsDisabled { get; init; }

    public IReadOnlyList<QuotaThreshold>? Thresholds { get; init; }
}

/// <summary>What to set in a template of quotas, new or not. What is null stays.</summary>
public sealed record QuotaTemplateSettings
{
    public string? Description { get; init; }

    /// <summary>In octets.</summary>
    public ulong? Limit { get; init; }

    public bool? IsSoft { get; init; }

    public IReadOnlyList<QuotaThreshold>? Thresholds { get; init; }
}

/// <summary>What a change of a template does to what was made of it.</summary>
public enum TemplateUpdate
{
    /// <summary>It stays as it is.</summary>
    Keep,

    /// <summary>What still matches the template changes with it.</summary>
    UpdateMatching,

    /// <summary>All changes with it: what was set there otherwise is lost.</summary>
    UpdateAll,
}

/// <summary>What to set in a file group, new or not. What is null stays.</summary>
public sealed record FileGroupSettings
{
    public string? Description { get; init; }

    /// <summary>Such as <c>*.jpg</c>.</summary>
    public IReadOnlyList<string>? Included { get; init; }

    public IReadOnlyList<string>? Excluded { get; init; }
}

/// <summary>What to set in a file screen, new or not. What is null stays, or comes from the template.</summary>
public sealed record FileScreenSettings
{
    /// <summary>
    /// The name of a template to make the screen of. <see cref="FileResourceManager.ResetFileScreenAsync"/> does it for one that is there.
    /// </summary>
    public string? Template { get; init; }

    public string? Description { get; init; }

    /// <summary>The names of the file groups that it refuses.</summary>
    public IReadOnlyList<string>? Groups { get; init; }

    /// <summary>Whether it refuses files, instead of only telling about them.</summary>
    public bool? IsActive { get; init; }

    public IReadOnlyList<FileNotification>? Notifications { get; init; }
}

/// <summary>What to set in a template of file screens, new or not. What is null stays.</summary>
public sealed record FileScreenTemplateSettings
{
    public string? Description { get; init; }

    /// <summary>The names of the file groups that it refuses.</summary>
    public IReadOnlyList<string>? Groups { get; init; }

    /// <summary>Whether it refuses files, instead of only telling about them.</summary>
    public bool? IsActive { get; init; }

    public IReadOnlyList<FileNotification>? Notifications { get; init; }
}

/// <summary>What to set in an exception of file screens, new or not. What is null stays.</summary>
public sealed record FileScreenExceptionSettings
{
    public string? Description { get; init; }

    /// <summary>The names of the file groups that it takes.</summary>
    public IReadOnlyList<string>? Groups { get; init; }
}

/// <summary>What to set in storage reports, new or not. What is null stays.</summary>
public sealed record StorageReportSettings
{
    public IReadOnlyList<string>? Folders { get; init; }

    public IReadOnlyList<StorageReportKind>? Kinds { get; init; }

    public IReadOnlyList<StorageReportFormat>? Formats { get; init; }

    /// <summary>Whether a person asks for it, instead of a schedule.</summary>
    public bool? IsInteractive { get; init; }

    /// <summary>Whom it is sent to, separated by semicolons.</summary>
    public string? MailTo { get; init; }

    public StorageReportSchedule? Schedule { get; init; }

    /// <summary>
    /// Properties of <c>MSFT_FSRMStorageReport</c> for one kind of report, such as <c>LargeFileMinimum</c>.
    /// </summary>
    public IReadOnlyList<(string Name, object? Value)> Others { get; init; } = [];
}

/// <summary>
/// The settings that the quotas, file screens and reports of a server share: <c>MSFT_FSRMSettings</c>.
/// </summary>
/// <param name="MailServer">The server that takes the mails.</param>
/// <param name="MailFrom">The sender of the mails.</param>
/// <param name="Administrators">The addresses that <c>[Admin Email]</c> stands for, separated by semicolons.</param>
/// <param name="MailInterval">How long it takes at least until the same mail is sent again, in minutes.</param>
/// <param name="EventInterval">The same for events in the log.</param>
/// <param name="CommandInterval">The same for programs.</param>
/// <param name="ReportInterval">The same for reports.</param>
/// <param name="IncidentFolder">The folder of the reports of notifications, on the server.</param>
/// <param name="ScheduledFolder">That of the reports of schedules.</param>
/// <param name="OnDemandFolder">That of the reports that a person asks for.</param>
/// <param name="RecordsScreenedFiles">
/// Whether the server keeps a record of the files that screens refuse, for the reports.
/// </param>
/// <param name="Row">
/// All the properties, also the limits and the defaults of the reports, such as <c>ReportLimitMaxFile</c>.
/// </param>
public sealed record FileResourceSettings(
    string MailServer,
    string MailFrom,
    string Administrators,
    TimeSpan MailInterval,
    TimeSpan EventInterval,
    TimeSpan CommandInterval,
    TimeSpan ReportInterval,
    string IncidentFolder,
    string ScheduledFolder,
    string OnDemandFolder,
    bool RecordsScreenedFiles,
    WmiRow Row)
{
    internal static FileResourceSettings From(WmiRow row)
    {
        return new(
            Text("SmtpServer"),
            Text("FromEmailAddress"),
            Text("AdminEmailAddress"),
            Minutes("EmailNotificationLimit"),
            Minutes("EventNotificationLimit"),
            Minutes("CommandNotificationLimit"),
            Minutes("ReportNotificationLimit"),
            Text("ReportLocationIncident"),
            Text("ReportLocationScheduled"),
            Text("ReportLocationOnDemand"),
            row.GetValue<bool>("ReportFileScreenAuditEnable") ?? false,
            row);

        string Text(string name) => row.GetString(name) ?? "";

        TimeSpan Minutes(string name) => TimeSpan.FromMinutes(Math.Max(0, row.GetValue<int>(name) ?? 0));
    }
}

/// <summary>
/// What to change in <see cref="FileResourceSettings"/>, whose properties have the same names. The rest stays.
/// </summary>
public sealed record FileResourceSettingsChange
{
    public string? MailServer { get; init; }

    public string? MailFrom { get; init; }

    public string? Administrators { get; init; }

    public TimeSpan? MailInterval { get; init; }

    public TimeSpan? EventInterval { get; init; }

    public TimeSpan? CommandInterval { get; init; }

    public TimeSpan? ReportInterval { get; init; }

    public string? IncidentFolder { get; init; }

    public string? ScheduledFolder { get; init; }

    public string? OnDemandFolder { get; init; }

    public bool? RecordsScreenedFiles { get; init; }

    /// <summary>Other properties of <c>MSFT_FSRMSettings</c>, such as <c>ReportLimitMaxFile</c>.</summary>
    public IReadOnlyList<(string Name, object? Value)> Others { get; init; } = [];
}

public enum ClassificationPropertyKind
{
    OrderedList = 1,
    MultipleChoice = 2,
    SingleChoice = 3,
    Text = 4,
    Texts = 5,
    Number = 6,
    YesNo = 7,
    DateTime = 8,
}

/// <summary>What files can be classified by: <c>MSFT_FSRMClassificationPropertyDefinition</c>.</summary>
/// <param name="Name">The name.</param>
/// <param name="DisplayName">The name for people.</param>
/// <param name="Description">The description.</param>
/// <param name="Kind">What values it has.</param>
/// <param name="Row">All the properties, also the possible values.</param>
public sealed record ClassificationProperty(
    string Name, string DisplayName, string Description, ClassificationPropertyKind Kind, WmiRow Row)
{
    internal static ClassificationProperty From(WmiRow row) => new(
        row.GetString("Name") ?? "",
        row.GetString("DisplayName") ?? "",
        row.GetString("Description") ?? "",
        (ClassificationPropertyKind)(row.GetValue<int>("Type") ?? 0),
        row);
}

/// <summary>
/// How files get a value of a <see cref="ClassificationProperty"/>: <c>MSFT_FSRMClassificationRule</c>.
/// </summary>
/// <param name="Name">The name.</param>
/// <param name="Description">The description.</param>
/// <param name="IsDisabled">Whether it is not used.</param>
/// <param name="Folders">The folders of the files.</param>
/// <param name="Property">The name of the property.</param>
/// <param name="Value">The value that it gets.</param>
/// <param name="Mechanism">What finds the files, such as <c>Content Classifier</c>.</param>
/// <param name="Row">All the properties.</param>
public sealed record ClassificationRule(
    string Name,
    string Description,
    bool IsDisabled,
    IReadOnlyList<string> Folders,
    string Property,
    string Value,
    string Mechanism,
    WmiRow Row)
{
    internal static ClassificationRule From(WmiRow row) => new(
        row.GetString("Name") ?? "",
        row.GetString("Description") ?? "",
        row.GetValue<bool>("Disabled") ?? false,
        row.GetArray<string>("Namespace"),
        row.GetString("Property") ?? "",
        row.GetString("PropertyValue") ?? "",
        row.GetString("ClassificationMechanism") ?? "",
        row);
}

public enum FileManagementActionKind
{
    /// <summary>Moves the files to a folder.</summary>
    Expire = 1,

    /// <summary>Runs a program for each file.</summary>
    Command = 2,

    /// <summary>Encrypts the files with rights management.</summary>
    Protect = 3,
}

/// <summary>What a <see cref="FileManagementJob"/> does with the files that it finds.</summary>
/// <param name="Kind">What it is.</param>
/// <param name="Folder">Where <see cref="FileManagementActionKind.Expire"/> moves them.</param>
/// <param name="Command">The program of <see cref="FileManagementActionKind.Command"/>.</param>
/// <param name="Arguments">Its arguments.</param>
public sealed record FileManagementAction(FileManagementActionKind Kind, string Folder, string Command, string Arguments);

/// <summary>
/// What is done with the files of folders that meet conditions, such as old ones: <c>MSFT_FSRMFileManagementJob</c>.
/// </summary>
/// <param name="Name">The name.</param>
/// <param name="Description">The description.</param>
/// <param name="IsDisabled">Whether it does not run.</param>
/// <param name="Folders">The folders of the files.</param>
/// <param name="Action">What it does with them.</param>
/// <param name="Schedule">When it runs.</param>
/// <param name="State">Whether it runs now.</param>
/// <param name="LastRun">When it last ran.</param>
/// <param name="LastFolder">The folder of its last report, on the server.</param>
/// <param name="LastError">What went wrong the last time.</param>
/// <param name="Row">All the properties, also the conditions.</param>
public sealed record FileManagementJob(
    string Name,
    string Description,
    bool IsDisabled,
    IReadOnlyList<string> Folders,
    FileManagementAction? Action,
    StorageReportSchedule? Schedule,
    StorageReportState State,
    DateTimeOffset? LastRun,
    string LastFolder,
    string LastError,
    WmiRow Row)
{
    internal static FileManagementJob From(WmiRow row) => new(
        row.GetString("Name") ?? "",
        row.GetString("Description") ?? "",
        row.GetValue<bool>("Disabled") ?? false,
        row.GetArray<string>("Namespace"),
        row.GetObject("Action") is { } action
            ? new FileManagementAction(
                (FileManagementActionKind)(action.GetValue<int>("Type") ?? 0),
                action.GetString("ExpirationFolder") ?? "",
                action.GetString("Command") ?? "",
                action.GetString("CommandParameters") ?? "")
            : null,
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
    private const string SettingsClass = "MSFT_FSRMSettings";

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

    /// <summary>Limits a folder that has no quota yet.</summary>
    public async Task<FolderQuota> CreateQuotaAsync(
        string path, QuotaSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        return FolderQuota.From(await CreateAsync(QuotaClass, ("Path", path), properties, cancellationToken).ConfigureAwait(false));
    }

    public async Task ChangeQuotaAsync(
        FolderQuota quota, QuotaSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(quota);
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        await ChangeAsync(quota.Row, properties, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a quota: the folder has no limit any more.</summary>
    public Task DeleteQuotaAsync(FolderQuota quota, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(quota);
        return client.DeleteRowAsync(PathOf(quota.Row), cancellationToken);
    }

    /// <summary>Gives a quota all the settings of a template.</summary>
    public Task ResetQuotaAsync(FolderQuota quota, string template, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(quota);
        return CallAsync(quota.Row, "Reset", [("Template", template)], cancellationToken);
    }

    /// <summary>Counts again how much is in the folder of a quota.</summary>
    public Task RecountQuotaAsync(FolderQuota quota, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(quota);
        return CallAsync(quota.Row, "Update", [], cancellationToken);
    }

    /// <summary>Creates a template of quotas.</summary>
    public async Task<QuotaTemplate> CreateQuotaTemplateAsync(
        string name, QuotaTemplateSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        return QuotaTemplate.From(await CreateAsync(QuotaTemplateClass, ("Name", name), properties, cancellationToken).ConfigureAwait(false));
    }

    public async Task ChangeQuotaTemplateAsync(
        QuotaTemplate template, QuotaTemplateSettings settings, TemplateUpdate update = TemplateUpdate.Keep, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        await ChangeAsync(template.Row, [.. properties, .. Update(update)], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a template. The quotas that were made of it stay.</summary>
    public Task DeleteQuotaTemplateAsync(QuotaTemplate template, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(template);
        return client.DeleteRowAsync(PathOf(template.Row), cancellationToken);
    }

    /// <summary>Gives each folder in a folder a quota of a template, now and when it is made.</summary>
    public async Task<AutoQuota> CreateAutoQuotaAsync(
        string path, string template, CancellationToken cancellationToken = default) =>
        AutoQuota.From(await CreateAsync(AutoQuotaClass, ("Path", path), [("Template", template)], cancellationToken)
            .ConfigureAwait(false));

    /// <summary>Takes another template, or the same as it is now.</summary>
    public Task ChangeAutoQuotaAsync(
        AutoQuota quota,
        string template,
        TemplateUpdate update = TemplateUpdate.Keep,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(quota);
        return ChangeAsync(quota.Row, [("Template", template), .. Update(update)], cancellationToken);
    }

    /// <summary>Stops giving quotas to the folders that are made. Those that were given stay.</summary>
    public Task DeleteAutoQuotaAsync(AutoQuota quota, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(quota);
        return client.DeleteRowAsync(PathOf(quota.Row), cancellationToken);
    }

    /// <summary>Creates a file group.</summary>
    public async Task<FileGroup> CreateFileGroupAsync(
        string name, FileGroupSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        return FileGroup.From(await CreateAsync(FileGroupClass, ("Name", name), properties, cancellationToken).ConfigureAwait(false));
    }

    public async Task ChangeFileGroupAsync(
        FileGroup group, FileGroupSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(group);
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        await ChangeAsync(group.Row, properties, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a file group.</summary>
    public Task DeleteFileGroupAsync(FileGroup group, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(group);
        return client.DeleteRowAsync(PathOf(group.Row), cancellationToken);
    }

    /// <summary>Screens the files of a folder that has no screen yet. Those that are there stay.</summary>
    public async Task<FileScreen> CreateFileScreenAsync(
        string path, FileScreenSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        return FileScreen.From(await CreateAsync(FileScreenClass, ("Path", path), properties, cancellationToken).ConfigureAwait(false));
    }

    public async Task ChangeFileScreenAsync(
        FileScreen screen, FileScreenSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(screen);
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        await ChangeAsync(screen.Row, properties, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a file screen: the folder takes all files.</summary>
    public Task DeleteFileScreenAsync(FileScreen screen, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(screen);
        return client.DeleteRowAsync(PathOf(screen.Row), cancellationToken);
    }

    /// <summary>Gives a file screen all the settings of a template.</summary>
    public Task ResetFileScreenAsync(FileScreen screen, string template, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(screen);
        return CallAsync(screen.Row, "Reset", [("Template", template)], cancellationToken);
    }

    /// <summary>Creates a template of file screens.</summary>
    public async Task<FileScreenTemplate> CreateFileScreenTemplateAsync(
        string name, FileScreenTemplateSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        return FileScreenTemplate.From(await CreateAsync(FileScreenTemplateClass, ("Name", name), properties, cancellationToken).ConfigureAwait(false));
    }

    public async Task ChangeFileScreenTemplateAsync(
        FileScreenTemplate template, FileScreenTemplateSettings settings, TemplateUpdate update = TemplateUpdate.Keep, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        await ChangeAsync(template.Row, [.. properties, .. Update(update)], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a template. The file screens that were made of it stay.</summary>
    public Task DeleteFileScreenTemplateAsync(FileScreenTemplate template, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(template);
        return client.DeleteRowAsync(PathOf(template.Row), cancellationToken);
    }

    /// <summary>Lets a folder take files that the screen of a folder above refuses.</summary>
    public async Task<FileScreenException> CreateFileScreenExceptionAsync(
        string path, FileScreenExceptionSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        return FileScreenException.From(await CreateAsync(FileScreenExceptionClass, ("Path", path), properties, cancellationToken).ConfigureAwait(false));
    }

    public async Task ChangeFileScreenExceptionAsync(
        FileScreenException exception, FileScreenExceptionSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(exception);
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        await ChangeAsync(exception.Row, properties, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes an exception.</summary>
    public Task DeleteFileScreenExceptionAsync(FileScreenException exception, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return client.DeleteRowAsync(PathOf(exception.Row), cancellationToken);
    }

    /// <summary>Creates storage reports, which are made together.</summary>
    public async Task<StorageReport> CreateReportAsync(
        string name, StorageReportSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        return StorageReport.From(await CreateAsync(ReportClass, ("Name", name), properties, cancellationToken).ConfigureAwait(false));
    }

    public async Task ChangeReportAsync(
        StorageReport report, StorageReportSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(settings);
        var properties = await PropertiesAsync(settings, cancellationToken).ConfigureAwait(false);
        await ChangeAsync(report.Row, properties, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a report and its schedule. The files that it made stay.</summary>
    public Task DeleteReportAsync(StorageReport report, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        return client.DeleteRowAsync(PathOf(report.Row), cancellationToken);
    }

    /// <summary>Makes the reports now. <see cref="StorageReport.State"/> says when it is done, in a new list.</summary>
    public Task RunReportAsync(StorageReport report, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        return CallAsync(report.Row, "Start", [("Queue", false)], cancellationToken);
    }

    /// <summary>Stops what <see cref="RunReportAsync"/> or the schedule started.</summary>
    public Task StopReportAsync(StorageReport report, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        return CallAsync(report.Row, "Stop", [], cancellationToken);
    }

    public async Task<FileResourceSettings> GetSettingsAsync(CancellationToken cancellationToken = default) =>
        await AllAsync(SettingsClass, FileResourceSettings.From, cancellationToken).ConfigureAwait(false) is [var settings, ..]
            ? settings
            : throw new WireFormatException("the server gave no settings");

    public Task ChangeSettingsAsync(
        FileResourceSettings settings, FileResourceSettingsChange change, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(change);
        return ChangeAsync(
            settings.Row,
            [
                .. Given(
                    ("SmtpServer", change.MailServer),
                    ("FromEmailAddress", change.MailFrom),
                    ("AdminEmailAddress", change.Administrators),
                    ("EmailNotificationLimit", Minutes(change.MailInterval)),
                    ("EventNotificationLimit", Minutes(change.EventInterval)),
                    ("CommandNotificationLimit", Minutes(change.CommandInterval)),
                    ("ReportNotificationLimit", Minutes(change.ReportInterval)),
                    ("ReportLocationIncident", change.IncidentFolder),
                    ("ReportLocationScheduled", change.ScheduledFolder),
                    ("ReportLocationOnDemand", change.OnDemandFolder),
                    ("ReportFileScreenAuditEnable", change.RecordsScreenedFiles)),
                .. change.Others,
            ],
            cancellationToken);

        static int? Minutes(TimeSpan? time) => time is { } t ? (int)Math.Ceiling(t.TotalMinutes) : null;
    }

    /// <summary>
    /// Sends a mail to <paramref name="to"/> with the mail server and the sender of the settings, as a test of them.
    /// </summary>
    public async Task SendTestMailAsync(string to, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(to);
        const string Method = "SendTestEmail";
        WmiMethodException.CheckRow(Method, await client.InvokeRowAsync(
            SettingsClass, Method, [("ToEmailAddress", to)], cancellationToken).ConfigureAwait(false));
    }

    public Task<IReadOnlyList<ClassificationProperty>> GetClassificationPropertiesAsync(
        CancellationToken cancellationToken = default) =>
        AllAsync("MSFT_FSRMClassificationPropertyDefinition", ClassificationProperty.From, cancellationToken);

    public Task<IReadOnlyList<ClassificationRule>> GetClassificationRulesAsync(CancellationToken cancellationToken = default) =>
        AllAsync("MSFT_FSRMClassificationRule", ClassificationRule.From, cancellationToken);

    public Task<IReadOnlyList<FileManagementJob>> GetFileManagementJobsAsync(CancellationToken cancellationToken = default) =>
        AllAsync("MSFT_FSRMFileManagementJob", FileManagementJob.From, cancellationToken);

    internal static DateTimeOffset? Date(WmiRow row, string name) =>
        row.TryGetValue(name, out var value) ? value as DateTimeOffset? : null;

    /// <summary>The numbers of an array as an enumeration, without those that it does not have.</summary>
    internal static IReadOnlyList<T> Enums<T>(WmiRow row, string name)
        where T : struct, Enum =>
        [.. row.GetArray<uint>(name).Select(n => (T)Enum.ToObject(typeof(T), n)).Where(Enum.IsDefined)];

    private static List<(string Name, object? Value)> Given(params (string Name, object? Value)[] properties) =>
        [.. properties.Where(p => p.Value is not null)];

    private static (string Name, object? Value)[] Update(TemplateUpdate update) => update switch
    {
        TemplateUpdate.UpdateMatching => [("UpdateDerivedMatching", true)],
        TemplateUpdate.UpdateAll => [("UpdateDerived", true)],
        _ => [],
    };

    private static uint[]? Codes<T>(IReadOnlyList<T>? values)
        where T : struct, Enum => values?.Select(v => Convert.ToUInt32(v, CultureInfo.InvariantCulture)).ToArray();

    private static string PathOf(WmiRow row) => row.Path ?? throw new ArgumentException("the object has no path", nameof(row));

    private async Task<List<(string Name, object? Value)>> PropertiesAsync(
        QuotaSettings settings, CancellationToken cancellationToken) => Given(
        ("Template", settings.Template),
        ("Description", settings.Description),
        ("Size", settings.Limit),
        ("SoftLimit", settings.IsSoft),
        ("Disabled", settings.IsDisabled),
        ("Threshold", await ThresholdsAsync(settings.Thresholds, cancellationToken).ConfigureAwait(false)));

    private async Task<List<(string Name, object? Value)>> PropertiesAsync(
        QuotaTemplateSettings settings, CancellationToken cancellationToken) => Given(
        ("Description", settings.Description),
        ("Size", settings.Limit),
        ("SoftLimit", settings.IsSoft),
        ("Threshold", await ThresholdsAsync(settings.Thresholds, cancellationToken).ConfigureAwait(false)));

    private static Task<List<(string Name, object? Value)>> PropertiesAsync(
        FileGroupSettings settings, CancellationToken cancellationToken) => Task.FromResult(Given(
        ("Description", settings.Description),
        ("IncludePattern", settings.Included?.ToArray()),
        ("ExcludePattern", settings.Excluded?.ToArray())));

    private async Task<List<(string Name, object? Value)>> PropertiesAsync(
        FileScreenSettings settings, CancellationToken cancellationToken) => Given(
        ("Template", settings.Template),
        ("Description", settings.Description),
        ("IncludeGroup", settings.Groups?.ToArray()),
        ("Active", settings.IsActive),
        ("Notification", await ActionsAsync(settings.Notifications, cancellationToken).ConfigureAwait(false)));

    private async Task<List<(string Name, object? Value)>> PropertiesAsync(
        FileScreenTemplateSettings settings, CancellationToken cancellationToken) => Given(
        ("Description", settings.Description),
        ("IncludeGroup", settings.Groups?.ToArray()),
        ("Active", settings.IsActive),
        ("Notification", await ActionsAsync(settings.Notifications, cancellationToken).ConfigureAwait(false)));

    private static Task<List<(string Name, object? Value)>> PropertiesAsync(
        FileScreenExceptionSettings settings, CancellationToken cancellationToken) => Task.FromResult(Given(
        ("Description", settings.Description), ("IncludeGroup", settings.Groups?.ToArray())));

    private async Task<List<(string Name, object? Value)>> PropertiesAsync(
        StorageReportSettings settings, CancellationToken cancellationToken)
    {
        var schedule = settings.Schedule is not { } wanted
            ? null
            : await client.NewObjectAsync(
                "MSFT_FSRMScheduledTask",
                Given(
                    ("Time", wanted.Time),
                    ("RunDuration", wanted.TimeLimit is { } limit ? (int)Math.Ceiling(limit.TotalHours) : null),
                    ("Weekly", wanted.DaysOfWeek.Count > 0 ? Codes(wanted.DaysOfWeek) : null),
                    ("Monthly", wanted.DaysOfMonth.Count > 0 ? wanted.DaysOfMonth.ToArray() : null)),
                cancellationToken).ConfigureAwait(false);
        return
        [
            .. Given(
                ("Namespace", settings.Folders?.ToArray()),
                ("ReportType", Codes(settings.Kinds)),
                ("ReportFormat", Codes(settings.Formats)),
                ("Interactive", settings.IsInteractive),
                ("MailTo", settings.MailTo),
                ("Schedule", schedule)),
            .. settings.Others,
        ];
    }

    private async Task<List<CimValue>?> ThresholdsAsync(
        IReadOnlyList<QuotaThreshold>? thresholds, CancellationToken cancellationToken)
    {
        if (thresholds is null)
        {
            return null;
        }

        var objects = new List<CimValue>(thresholds.Count);
        foreach (var threshold in thresholds)
        {
            var actions = threshold.Notifications.Count > 0
                ? await ActionsAsync(threshold.Notifications, cancellationToken).ConfigureAwait(false)
                : null;
            objects.Add(await client.NewObjectAsync(
                "MSFT_FSRMQuotaThreshold", Given(("Percentage", threshold.Percentage), ("Action", actions)), cancellationToken)
                .ConfigureAwait(false));
        }

        return objects;
    }

    private async Task<List<CimValue>?> ActionsAsync(
        IReadOnlyList<FileNotification>? notifications, CancellationToken cancellationToken)
    {
        if (notifications is null)
        {
            return null;
        }

        var objects = new List<CimValue>(notifications.Count);
        foreach (var notification in notifications)
        {
            objects.Add(await client.NewObjectAsync("MSFT_FSRMAction", notification.Properties(), cancellationToken)
                .ConfigureAwait(false));
        }

        return objects;
    }

    private async Task<WmiRow> CreateAsync(
        string className,
        (string Name, object? Value) key,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken)
    {
        var path = await client.CreateRowAsync(className, [key, .. properties], cancellationToken).ConfigureAwait(false);
        return await client.GetRowAsync(path, cancellationToken).ConfigureAwait(false);
    }

    private Task ChangeAsync(
        WmiRow row, IReadOnlyList<(string Name, object? Value)> properties, CancellationToken cancellationToken) =>
        properties.Count > 0 ? client.UpdateRowAsync(PathOf(row), properties, cancellationToken) : Task.CompletedTask;

    private async Task CallAsync(
        WmiRow row, string method, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken) =>
        WmiMethodException.CheckRow(
            method, await client.InvokeRowAsync(PathOf(row), method, arguments, cancellationToken).ConfigureAwait(false));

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
