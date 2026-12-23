using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace Devolutions.IronMsrpc.Interfaces.TaskScheduler;

/// <summary>
/// A trigger of a task (MS-TSCH 2.5.3), with what all of them have. Those that the model does not know have this class.
/// </summary>
/// <remarks>
/// A date of the kind <see cref="DateTimeKind.Unspecified"/> is in the local time of the server, and follows its
/// daylight saving time. A date with an offset is read in the local time of this computer.
/// </remarks>
public class TaskTrigger : TaskElement
{
    private static readonly string[] CommonOrder =
        ["Enabled", "StartBoundary", "EndBoundary", "Repetition", "ExecutionTimeLimit"];

    private protected TaskTrigger(XElement element)
        : base(element) => Repetition = new TaskRepetition(this);

    /// <summary>The name of its element, such as <c>TimeTrigger</c>.</summary>
    public string Type => Xml!.Name.LocalName;

    public string? Id
    {
        get => GetAttribute("id");
        set => SetAttribute("id", value);
    }

    /// <summary>True by default.</summary>
    public bool? Enabled
    {
        get => GetBoolean("Enabled");
        set => SetBoolean("Enabled", value);
    }

    /// <summary>When the trigger starts to work. Time and calendar triggers need it.</summary>
    public DateTime? StartBoundary
    {
        get => GetDateTime("StartBoundary");
        set => SetDateTime("StartBoundary", value);
    }

    /// <summary>When the trigger stops to work.</summary>
    public DateTime? EndBoundary
    {
        get => GetDateTime("EndBoundary");
        set => SetDateTime("EndBoundary", value);
    }

    /// <summary>How the task starts again after the trigger started it.</summary>
    public TaskRepetition Repetition { get; }

    /// <summary>How long the task may run when this trigger started it.</summary>
    public TimeSpan? ExecutionTimeLimit
    {
        get => GetDuration("ExecutionTimeLimit");
        set => SetDuration("ExecutionTimeLimit", value);
    }

    private protected override IReadOnlyList<string> ChildOrder => CommonOrder;

    internal static TaskTrigger View(XElement element) =>
        element.Name.Namespace != Namespace ? new TaskTrigger(element) : element.Name.LocalName switch
        {
            BootTrigger.ElementName => new BootTrigger(element),
            RegistrationTrigger.ElementName => new RegistrationTrigger(element),
            IdleTrigger.ElementName => new IdleTrigger(element),
            TimeTrigger.ElementName => new TimeTrigger(element),
            EventTrigger.ElementName => new EventTrigger(element),
            LogonTrigger.ElementName => new LogonTrigger(element),
            SessionStateChangeTrigger.ElementName => new SessionStateChangeTrigger(element),
            CalendarTrigger.ElementName => new CalendarTrigger(element),
            _ => new TaskTrigger(element),
        };

    private protected static string[] OrderWith(params string[] names) => [.. CommonOrder, .. names];
}

/// <summary><c>Repetition</c>.</summary>
public sealed class TaskRepetition : TaskSection
{
    internal TaskRepetition(TaskElement parent)
        : base(parent, "Repetition")
    {
    }

    /// <summary>From 1 minute to 31 days. It is required.</summary>
    public TimeSpan? Interval
    {
        get => GetDuration("Interval");
        set => SetDuration("Interval", value);
    }

    /// <summary>For how long the task starts again.</summary>
    public TimeSpan? Duration
    {
        get => GetDuration("Duration");
        set => SetDuration("Duration", value);
    }

    /// <summary>Whether the instances that run then stop at the end of the duration. False by default.</summary>
    public bool? StopAtDurationEnd
    {
        get => GetBoolean("StopAtDurationEnd");
        set => SetBoolean("StopAtDurationEnd", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } =
        ["Interval", "Duration", "StopAtDurationEnd"];
}

/// <summary>When the system starts.</summary>
public sealed class BootTrigger : TaskTrigger
{
    internal const string ElementName = "BootTrigger";

    private static readonly string[] Order = OrderWith("Delay");

    public BootTrigger()
        : this(NewElement(ElementName))
    {
    }

    internal BootTrigger(XElement element)
        : base(element)
    {
    }

    public TimeSpan? Delay
    {
        get => GetDuration("Delay");
        set => SetDuration("Delay", value);
    }

    private protected override IReadOnlyList<string> ChildOrder => Order;
}

/// <summary>When the task is registered or updated.</summary>
public sealed class RegistrationTrigger : TaskTrigger
{
    internal const string ElementName = "RegistrationTrigger";

    private static readonly string[] Order = OrderWith("Delay");

    public RegistrationTrigger()
        : this(NewElement(ElementName))
    {
    }

    internal RegistrationTrigger(XElement element)
        : base(element)
    {
    }

    public TimeSpan? Delay
    {
        get => GetDuration("Delay");
        set => SetDuration("Delay", value);
    }

    private protected override IReadOnlyList<string> ChildOrder => Order;
}

/// <summary>When the computer becomes idle, as <see cref="TaskSettings.IdleSettings"/> says.</summary>
public sealed class IdleTrigger : TaskTrigger
{
    internal const string ElementName = "IdleTrigger";

    public IdleTrigger()
        : this(NewElement(ElementName))
    {
    }

    internal IdleTrigger(XElement element)
        : base(element)
    {
    }
}

/// <summary>At its <see cref="TaskTrigger.StartBoundary"/>.</summary>
public sealed class TimeTrigger : TaskTrigger
{
    internal const string ElementName = "TimeTrigger";

    private static readonly string[] Order = OrderWith("RandomDelay");

    public TimeTrigger()
        : this(NewElement(ElementName))
    {
    }

    internal TimeTrigger(XElement element)
        : base(element)
    {
    }

    /// <summary>The longest random delay.</summary>
    public TimeSpan? RandomDelay
    {
        get => GetDuration("RandomDelay");
        set => SetDuration("RandomDelay", value);
    }

    private protected override IReadOnlyList<string> ChildOrder => Order;
}

/// <summary>A value of an event, by the name that <c>$(name)</c> refers to in the actions.</summary>
/// <param name="Name">The name.</param>
/// <param name="Query">The XPath of the value in the event.</param>
public sealed record TaskValueQuery(string Name, string Query);

/// <summary>When an event is logged.</summary>
public sealed class EventTrigger : TaskTrigger
{
    internal const string ElementName = "EventTrigger";

    private static readonly string[] Order = OrderWith(
        "Subscription", "Delay", "PeriodOfOccurrence", "NumberOfOccurrences", "MatchingElement", "ValueQueries");

    public EventTrigger()
        : this(NewElement(ElementName))
    {
    }

    internal EventTrigger(XElement element)
        : base(element)
    {
    }

    /// <summary>The query for the events: the text of a <c>QueryList</c> document. It is required.</summary>
    public string? Subscription
    {
        get => GetText("Subscription");
        set => SetText("Subscription", value);
    }

    public TimeSpan? Delay
    {
        get => GetDuration("Delay");
        set => SetDuration("Delay", value);
    }

    /// <summary>The period in which <see cref="NumberOfOccurrences"/> events must occur.</summary>
    public TimeSpan? PeriodOfOccurrence
    {
        get => GetDuration("PeriodOfOccurrence");
        set => SetDuration("PeriodOfOccurrence", value);
    }

    /// <summary>From 1, the default, to 32.</summary>
    public int? NumberOfOccurrences
    {
        get => GetInt32("NumberOfOccurrences");
        set => SetInt32("NumberOfOccurrences", value);
    }

    public string? MatchingElement
    {
        get => GetText("MatchingElement");
        set => SetText("MatchingElement", value);
    }

    /// <summary>The values of the event for the actions, 32 at most.</summary>
    public IReadOnlyList<TaskValueQuery>? ValueQueries
    {
        get => Child("ValueQueries")?.Elements(Namespace + "Value")
            .Select(e => new TaskValueQuery(e.Attribute("name")?.Value ?? "", e.Value)).ToList();
        set
        {
            if (value is null)
            {
                SetText("ValueQueries", null);
                return;
            }

            var queries = value.Select(q => new XElement(
                Namespace + "Value", new XAttribute("name", VerifyText(q.Name)), VerifyText(q.Query))).ToList();
            var container = GetOrAddChild("ValueQueries");
            container.Elements(Namespace + "Value").Remove();
            container.Add(queries);
        }
    }

    private protected override IReadOnlyList<string> ChildOrder => Order;
}

/// <summary>When a user logs on.</summary>
public sealed class LogonTrigger : TaskTrigger
{
    internal const string ElementName = "LogonTrigger";

    private static readonly string[] Order = OrderWith("UserId", "Delay");

    public LogonTrigger()
        : this(NewElement(ElementName))
    {
    }

    internal LogonTrigger(XElement element)
        : base(element)
    {
    }

    /// <summary>The user; any one if null.</summary>
    public string? UserId
    {
        get => GetText("UserId");
        set => SetText("UserId", value);
    }

    public TimeSpan? Delay
    {
        get => GetDuration("Delay");
        set => SetDuration("Delay", value);
    }

    private protected override IReadOnlyList<string> ChildOrder => Order;
}

/// <summary><c>StateChange</c>.</summary>
public enum TaskSessionStateChange
{
    ConsoleConnect,
    ConsoleDisconnect,
    RemoteConnect,
    RemoteDisconnect,
    SessionLock,
    SessionUnlock,
}

/// <summary>When the session of a user is connected, disconnected, locked or unlocked.</summary>
public sealed class SessionStateChangeTrigger : TaskTrigger
{
    internal const string ElementName = "SessionStateChangeTrigger";

    private static readonly string[] Order = OrderWith("UserId", "Delay", "StateChange");

    public SessionStateChangeTrigger()
        : this(NewElement(ElementName))
    {
    }

    internal SessionStateChangeTrigger(XElement element)
        : base(element)
    {
    }

    /// <summary>The user; any one if null.</summary>
    public string? UserId
    {
        get => GetText("UserId");
        set => SetText("UserId", value);
    }

    public TimeSpan? Delay
    {
        get => GetDuration("Delay");
        set => SetDuration("Delay", value);
    }

    /// <summary>It is required.</summary>
    public TaskSessionStateChange? StateChange
    {
        get => GetEnum<TaskSessionStateChange>("StateChange");
        set => SetEnum("StateChange", value);
    }

    private protected override IReadOnlyList<string> ChildOrder => Order;
}

/// <summary>Days of the week, with the values that they have in Windows.</summary>
[Flags]
public enum TaskDaysOfWeek
{
    None = 0,
    Sunday = 1,
    Monday = 1 << 1,
    Tuesday = 1 << 2,
    Wednesday = 1 << 3,
    Thursday = 1 << 4,
    Friday = 1 << 5,
    Saturday = 1 << 6,
    All = (1 << 7) - 1,
}

/// <summary>Months.</summary>
[Flags]
public enum TaskMonths
{
    None = 0,
    January = 1,
    February = 1 << 1,
    March = 1 << 2,
    April = 1 << 3,
    May = 1 << 4,
    June = 1 << 5,
    July = 1 << 6,
    August = 1 << 7,
    September = 1 << 8,
    October = 1 << 9,
    November = 1 << 10,
    December = 1 << 11,
    All = (1 << 12) - 1,
}

/// <summary>
/// Weeks of a month. Windows has a property of its own for the last one, where it is not a value of the others.
/// </summary>
[Flags]
public enum TaskWeeks
{
    None = 0,
    First = 1,
    Second = 1 << 1,
    Third = 1 << 2,
    Fourth = 1 << 3,
    Last = 1 << 4,
    All = (1 << 5) - 1,
}

/// <summary>
/// On some days, at the time of its <see cref="TaskTrigger.StartBoundary"/>. It has exactly one of the four schedules:
/// to change to another, <see cref="TaskSection.Remove"/> the one it has.
/// </summary>
public sealed class CalendarTrigger : TaskTrigger
{
    internal const string ElementName = "CalendarTrigger";

    private static readonly string[] Order = OrderWith(
        "RandomDelay", "ScheduleByDay", "ScheduleByWeek", "ScheduleByMonth", "ScheduleByMonthDayOfWeek");

    public CalendarTrigger()
        : this(NewElement(ElementName))
    {
    }

    internal CalendarTrigger(XElement element)
        : base(element)
    {
        ByDay = new TaskDailySchedule(this);
        ByWeek = new TaskWeeklySchedule(this);
        ByMonth = new TaskMonthlySchedule(this);
        ByMonthDayOfWeek = new TaskMonthlyDayOfWeekSchedule(this);
    }

    /// <summary>The longest random delay.</summary>
    public TimeSpan? RandomDelay
    {
        get => GetDuration("RandomDelay");
        set => SetDuration("RandomDelay", value);
    }

    public TaskDailySchedule ByDay { get; }

    public TaskWeeklySchedule ByWeek { get; }

    /// <summary>On days of months by their numbers.</summary>
    public TaskMonthlySchedule ByMonth { get; }

    /// <summary>On days of the week of some weeks of months, such as each second Tuesday.</summary>
    public TaskMonthlyDayOfWeekSchedule ByMonthDayOfWeek { get; }

    private protected override IReadOnlyList<string> ChildOrder => Order;
}

/// <summary>A schedule of a <see cref="CalendarTrigger"/>.</summary>
public abstract class TaskSchedule : TaskSection
{
    private static readonly string[] DayNames =
        ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

    private static readonly string[] MonthNames =
    [
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December",
    ];

    private protected TaskSchedule(TaskElement parent, string name)
        : base(parent, name)
    {
    }

    private protected TaskDaysOfWeek? Days
    {
        get => (TaskDaysOfWeek?)GetFlags("DaysOfWeek", DayNames);
        set => SetFlags("DaysOfWeek", DayNames, (uint?)value);
    }

    private protected TaskMonths? MonthFlags
    {
        get => (TaskMonths?)GetFlags("Months", MonthNames);
        set => SetFlags("Months", MonthNames, (uint?)value);
    }
}

/// <summary><c>ScheduleByDay</c>.</summary>
public sealed class TaskDailySchedule : TaskSchedule
{
    internal TaskDailySchedule(TaskElement parent)
        : base(parent, "ScheduleByDay")
    {
    }

    /// <summary>From 1, for each day, to 365.</summary>
    public int? DaysInterval
    {
        get => GetInt32("DaysInterval");
        set => SetInt32("DaysInterval", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["DaysInterval"];
}

/// <summary><c>ScheduleByWeek</c>.</summary>
public sealed class TaskWeeklySchedule : TaskSchedule
{
    internal TaskWeeklySchedule(TaskElement parent)
        : base(parent, "ScheduleByWeek")
    {
    }

    /// <summary>From 1, for each week, to 52.</summary>
    public int? WeeksInterval
    {
        get => GetInt32("WeeksInterval");
        set => SetInt32("WeeksInterval", value);
    }

    /// <summary>It is required.</summary>
    public TaskDaysOfWeek? DaysOfWeek
    {
        get => Days;
        set => Days = value;
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["WeeksInterval", "DaysOfWeek"];
}

/// <summary><c>ScheduleByMonth</c>.</summary>
public sealed class TaskMonthlySchedule : TaskSchedule
{
    private const string LastDay = "Last";

    internal TaskMonthlySchedule(TaskElement parent)
        : base(parent, "ScheduleByMonth")
    {
    }

    /// <summary>
    /// Days from 1 to 31, without <see cref="LastDayOfMonth"/>. One of the two is required.
    /// </summary>
    public IReadOnlyList<int>? DaysOfMonth
    {
        get => Child("DaysOfMonth")?.Elements(Namespace + "Day").Where(e => !IsLast(e))
            .Select(e => Convert("DaysOfMonth", e.Value, XmlConvert.ToInt32)).ToList();
        set
        {
            if (value is null && !LastDayOfMonth)
            {
                SetText("DaysOfMonth", null);
                return;
            }

            var container = GetOrAddChild("DaysOfMonth");
            container.Elements(Namespace + "Day").Where(e => !IsLast(e)).Remove();
            container.AddFirst((value ?? []).Select(
                d => new XElement(Namespace + "Day", d.ToString(CultureInfo.InvariantCulture))));
        }
    }

    /// <summary>Whether the task runs on the last day of the month, whatever its number.</summary>
    public bool LastDayOfMonth
    {
        get => Child("DaysOfMonth")?.Elements(Namespace + "Day").Any(IsLast) ?? false;
        set
        {
            if (value && !LastDayOfMonth)
            {
                GetOrAddChild("DaysOfMonth").Add(new XElement(Namespace + "Day", LastDay));
            }
            else if (!value)
            {
                Child("DaysOfMonth")?.Elements(Namespace + "Day").Where(IsLast).Remove();
            }
        }
    }

    /// <summary>Each month if null.</summary>
    public TaskMonths? Months
    {
        get => MonthFlags;
        set => MonthFlags = value;
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["DaysOfMonth", "Months"];

    private static bool IsLast(XElement day) => day.Value.Trim() == LastDay;
}

/// <summary><c>ScheduleByMonthDayOfWeek</c>.</summary>
public sealed class TaskMonthlyDayOfWeekSchedule : TaskSchedule
{
    private static readonly string[] WeekNames = ["1", "2", "3", "4", "Last"];

    internal TaskMonthlyDayOfWeekSchedule(TaskElement parent)
        : base(parent, "ScheduleByMonthDayOfWeek")
    {
    }

    /// <summary>It is required.</summary>
    public TaskWeeks? Weeks
    {
        get
        {
            if (Child("Weeks") is not { } container)
            {
                return null;
            }

            var weeks = TaskWeeks.None;
            foreach (var week in container.Elements(Namespace + "Week"))
            {
                weeks |= Convert("Weeks", week.Value, text => Array.IndexOf(WeekNames, text) is >= 0 and var i
                    ? (TaskWeeks)(1 << i)
                    : throw new FormatException());
            }

            return weeks;
        }

        set
        {
            if (value is not { } weeks)
            {
                SetText("Weeks", null);
                return;
            }

            if ((weeks & ~TaskWeeks.All) != 0)
            {
                throw new ArgumentOutOfRangeException(nameof(value));
            }

            var container = GetOrAddChild("Weeks");
            container.Elements(Namespace + "Week").Remove();
            container.Add(WeekNames.Where((_, i) => ((int)weeks & (1 << i)) != 0)
                .Select(w => new XElement(Namespace + "Week", w)));
        }
    }

    /// <summary>It is required.</summary>
    public TaskDaysOfWeek? DaysOfWeek
    {
        get => Days;
        set => Days = value;
    }

    /// <summary>Each month if null.</summary>
    public TaskMonths? Months
    {
        get => MonthFlags;
        set => MonthFlags = value;
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["Weeks", "DaysOfWeek", "Months"];
}
