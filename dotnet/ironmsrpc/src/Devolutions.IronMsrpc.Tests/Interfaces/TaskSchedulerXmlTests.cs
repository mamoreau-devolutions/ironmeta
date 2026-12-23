using System.Xml.Linq;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>The model of the XML of tasks.</summary>
public class TaskSchedulerXmlTests
{
    /// <summary>In the order of Windows, with elements that the model does not know.</summary>
    private const string Exported = """
        <?xml version="1.0" encoding="UTF-16"?>
        <Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" xmlns:x="urn:x" x:mark="1">
          <!-- A comment -->
          <RegistrationInfo>
            <Date>2026-01-02T03:04:05.5</Date>
            <Author>CONTOSO\alice</Author>
            <Future level="2">kept</Future>
            <URI>\A\Backup</URI>
          </RegistrationInfo>
          <Triggers>
            <CalendarTrigger id="weekly">
              <Repetition>
                <Interval>PT15M</Interval>
                <StopAtDurationEnd>false</StopAtDurationEnd>
              </Repetition>
              <StartBoundary>2026-01-02T03:00:00</StartBoundary>
              <Enabled>true</Enabled>
              <ScheduleByWeek>
                <DaysOfWeek>
                  <Monday />
                  <Friday />
                </DaysOfWeek>
                <WeeksInterval>2</WeeksInterval>
              </ScheduleByWeek>
            </CalendarTrigger>
            <WnfStateChangeTrigger>
              <Enabled>true</Enabled>
              <StateName>7508BCA3380C960C</StateName>
            </WnfStateChangeTrigger>
          </Triggers>
          <Settings>
            <MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
            <IdleSettings>
              <StopOnIdleEnd>true</StopOnIdleEnd>
            </IdleSettings>
            <Unknown><Enabled>0</Enabled></Unknown>
            <Hidden> 1 </Hidden>
            <ExecutionTimeLimit>P3D</ExecutionTimeLimit>
          </Settings>
          <Actions Context="LocalSystem">
            <Exec id="one">
              <Command>%windir%\a.exe</Command>
              <Arguments>/a "b &amp; c"</Arguments>
            </Exec>
            <ComHandler>
              <ClassId>{0F8FAD5B-D9CB-469F-A165-70867728950E}</ClassId>
              <Data><![CDATA[some <data>]]></Data>
            </ComHandler>
            <ShowMessage><Title>Hi</Title><Body>There</Body></ShowMessage>
          </Actions>
          <Principals>
            <Principal id="LocalSystem">
              <UserId>S-1-5-18</UserId>
              <RequiredPrivileges>
                <Privilege>SeBackupPrivilege</Privilege>
                <Privilege>SeRestorePrivilege</Privilege>
              </RequiredPrivileges>
            </Principal>
          </Principals>
          <x:Extension>data</x:Extension>
        </Task>
        """;

    private static readonly XNamespace Ns = TaskElement.Namespace;

    [Fact]
    public void ReadsAnExportedTask()
    {
        var task = TaskDefinition.Parse('\uFEFF' + Exported);
        Assert.Equal("1.3", task.Version);
        Assert.Equal((@"CONTOSO\alice", @"\A\Backup"), (task.RegistrationInfo.Author, task.RegistrationInfo.Uri));
        Assert.Equal(new DateTime(2026, 1, 2, 3, 4, 5, 500), task.RegistrationInfo.Date);
        Assert.Equal(DateTimeKind.Unspecified, task.RegistrationInfo.Date!.Value.Kind);
        Assert.Null(task.RegistrationInfo.Description);

        Assert.Equal(2, task.Triggers.Count);
        var weekly = Assert.IsType<CalendarTrigger>(task.Triggers[0]);
        Assert.Equal(("weekly", true), (weekly.Id, weekly.Enabled));
        Assert.Equal(TimeSpan.FromMinutes(15), weekly.Repetition.Interval);
        Assert.False(weekly.Repetition.StopAtDurationEnd);
        Assert.Equal(TaskDaysOfWeek.Monday | TaskDaysOfWeek.Friday, weekly.ByWeek.DaysOfWeek);
        Assert.Equal(2, weekly.ByWeek.WeeksInterval);
        Assert.Equal((true, false), (weekly.ByWeek.Exists, weekly.ByDay.Exists));
        Assert.Null(weekly.ByDay.DaysInterval);
        var other = task.Triggers[1];
        Assert.Equal(typeof(TaskTrigger), other.GetType());
        Assert.Equal(("WnfStateChangeTrigger", true), (other.Type, other.Enabled));
        Assert.Equal("7508BCA3380C960C", other.Xml!.Element(Ns + "StateName")!.Value);

        Assert.Equal(TaskInstancesPolicy.Queue, task.Settings.MultipleInstancesPolicy);
        Assert.Equal((true, null), (task.Settings.Hidden, task.Settings.Enabled));
        Assert.Equal(TimeSpan.FromDays(3), task.Settings.ExecutionTimeLimit);
        Assert.True(task.Settings.IdleSettings.StopOnIdleEnd);
        Assert.False(task.Settings.MaintenanceSettings.Exists);

        Assert.Equal("LocalSystem", task.ActionsContext);
        var exec = Assert.IsType<ExecAction>(task.Actions[0]);
        Assert.Equal(("one", @"%windir%\a.exe"), (exec.Id, exec.Command));
        Assert.Equal(("/a \"b & c\"", null), (exec.Arguments, exec.WorkingDirectory));
        var com = Assert.IsType<ComHandlerAction>(task.Actions[1]);
        Assert.Equal((new Guid("0f8fad5b-d9cb-469f-a165-70867728950e"), "some <data>"), (com.ClassId, com.Data));
        Assert.Equal("ShowMessage", task.Actions[2].Type);

        var principal = Assert.Single(task.Principals);
        Assert.Equal(("LocalSystem", "S-1-5-18"), (principal.Id, principal.UserId));
        Assert.Null(principal.LogonType);
        Assert.Equal(["SeBackupPrivilege", "SeRestorePrivilege"], principal.RequiredPrivileges);
    }

    [Fact]
    public void KeepsWhatItDoesNotKnow()
    {
        var before = XDocument.Parse(Exported, LoadOptions.PreserveWhitespace);
        var task = TaskDefinition.Parse(Exported);
        Assert.True(XNode.DeepEquals(before, XDocument.Parse(task.ToXml(), LoadOptions.PreserveWhitespace)));

        // Changes touch nothing else.
        task.RegistrationInfo.Description = "New";
        task.Settings.Enabled = false;
        ((ExecAction)task.Actions[0]).Command = "b.exe";
        Assert.True(task.Triggers.Remove(task.Triggers[0]));
        var after = TaskDefinition.Parse(task.ToXml());
        Assert.Equal(("New", false, "b.exe"), (
            after.RegistrationInfo.Description, after.Settings.Enabled, ((ExecAction)after.Actions[0]).Command));
        Assert.Equal("WnfStateChangeTrigger", Assert.Single(after.Triggers).Type);

        after.RegistrationInfo.Description = null;
        after.Settings.Enabled = null;
        ((ExecAction)after.Actions[0]).Command = @"%windir%\a.exe";
        before.Root!.Element(Ns + "Triggers")!.Elements().First().Remove();
        Assert.True(XNode.DeepEquals(before, XDocument.Parse(after.ToXml(), LoadOptions.PreserveWhitespace)));
    }

    /// <summary>New elements are in the order of the schema, whatever the order of the properties.</summary>
    [Fact]
    public void WritesInOrder()
    {
        var task = new TaskDefinition { ActionsContext = "Author" };
        task.Actions.Add(new ExecAction { WorkingDirectory = @"C:\", Arguments = "/c exit 3", Command = "cmd.exe" });
        task.Principals.Add(
            new TaskPrincipal { RunLevel = TaskRunLevel.HighestAvailable, UserId = "S-1-5-18", Id = "Author" });
        task.Settings.Priority = 7;
        task.Settings.AllowStartOnDemand = true;
        task.Triggers.Add(new TimeTrigger { StartBoundary = new DateTime(2099, 1, 2, 3, 4, 5), Enabled = true });
        task.RegistrationInfo.Description = "x";
        var expected = $"""
            <Task version="1.2" xmlns="{Ns}">
              <RegistrationInfo><Description>x</Description></RegistrationInfo>
              <Triggers>
                <TimeTrigger><Enabled>true</Enabled><StartBoundary>2099-01-02T03:04:05</StartBoundary></TimeTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
              </Principals>
              <Settings><AllowStartOnDemand>true</AllowStartOnDemand><Priority>7</Priority></Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>cmd.exe</Command><Arguments>/c exit 3</Arguments><WorkingDirectory>C:\</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;
        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"utf-16\"?>", task.ToXml());
        Assert.Equal(XElement.Parse(expected).ToString(), XElement.Parse(task.ToXml()).ToString());
    }

    [Fact]
    public void EveryPropertyComesBack()
    {
        var definition = AllTriggers();
        var settings = definition.Settings;
        settings.AllowStartOnDemand = settings.StartWhenAvailable = settings.WakeToRun = settings.Hidden = true;
        settings.AllowHardTerminate = settings.DisallowStartIfOnBatteries = settings.StopIfGoingOnBatteries = false;
        settings.RunOnlyIfIdle = settings.RunOnlyIfNetworkAvailable = settings.Volatile = false;
        settings.UseUnifiedSchedulingEngine = settings.DisallowStartOnRemoteAppSession = true;
        settings.NetworkProfileName = "net";
        settings.NetworkSettings.Name = "net";
        settings.NetworkSettings.Id = Guid.Empty;
        settings.DeleteExpiredTaskAfter = TimeSpan.Zero;
        settings.RestartOnFailure.Count = 3;
        settings.RestartOnFailure.Interval = TimeSpan.FromMinutes(1);
        settings.MaintenanceSettings.Deadline = TimeSpan.FromDays(2);
        settings.MaintenanceSettings.Period = TimeSpan.FromDays(1);
        settings.MaintenanceSettings.Exclusive = false;
        definition.Principals.Add(new TaskPrincipal
        {
            GroupId = "S-1-5-32-544",
            DisplayName = "d",
            LogonType = TaskPrincipalLogonType.S4U,
            ProcessTokenSidType = TaskProcessTokenSidType.Unrestricted,
            RequiredPrivileges = ["SeBackupPrivilege"],
        });

        var task = TaskDefinition.Parse(definition.ToXml());
        Assert.Equal(TimeSpan.Zero, task.Settings.DeleteExpiredTaskAfter);
        Assert.Equal(3, task.Settings.RestartOnFailure.Count);
        Assert.Equal(TimeSpan.FromMinutes(1), task.Settings.RestartOnFailure.Interval);
        Assert.Equal(TimeSpan.FromDays(2), task.Settings.MaintenanceSettings.Deadline);
        Assert.Equal(Guid.Empty, task.Settings.NetworkSettings.Id);
        Assert.Equal((false, true), (task.Settings.Volatile, task.Settings.UseUnifiedSchedulingEngine));
        Assert.Equal(TaskPrincipalLogonType.S4U, task.Principals[0].LogonType);
        Assert.Equal(TaskProcessTokenSidType.Unrestricted, task.Principals[0].ProcessTokenSidType);

        Assert.Equal(definition.Triggers.Select(t => t.GetType()), task.Triggers.Select(t => t.GetType()));
        Assert.DoesNotContain(typeof(TaskTrigger), task.Triggers.Select(t => t.GetType()));
        var @event = Assert.Single(task.Triggers.OfType<EventTrigger>());
        Assert.Equal([new TaskValueQuery("id", "Event/System/EventID")], @event.ValueQueries!);
        Assert.Contains("<QueryList>", @event.Subscription);
        Assert.Equal(
            TaskSessionStateChange.SessionLock,
            Assert.Single(task.Triggers.OfType<SessionStateChangeTrigger>()).StateChange);
        var calendars = task.Triggers.OfType<CalendarTrigger>().ToList();
        Assert.Equal(2, calendars[0].ByDay.DaysInterval);
        Assert.Equal(TaskDaysOfWeek.All, calendars[1].ByWeek.DaysOfWeek);
        Assert.Equal([1, 31], calendars[2].ByMonth.DaysOfMonth);
        Assert.True(calendars[2].ByMonth.LastDayOfMonth);
        Assert.Equal(TaskMonths.January | TaskMonths.December, calendars[2].ByMonth.Months);
        Assert.Equal(TaskWeeks.Second | TaskWeeks.Last, calendars[3].ByMonthDayOfWeek.Weeks);
        Assert.Equal(TaskDaysOfWeek.Tuesday, calendars[3].ByMonthDayOfWeek.DaysOfWeek);
        Assert.Equal(TaskMonths.All, calendars[3].ByMonthDayOfWeek.Months);
    }

    [Fact]
    public void SectionsAppearWhenSet()
    {
        var task = new TaskDefinition();
        Assert.False(task.Settings.Exists);
        task.Settings.Enabled = null;
        task.Settings.IdleSettings.Duration = null;
        task.ActionsContext = null;
        Assert.Empty(task.Actions);
        Assert.Empty(task.Xml!.Elements());

        task.Settings.IdleSettings.Duration = TimeSpan.FromMinutes(10);
        Assert.True(task.Settings.IdleSettings.Exists);
        Assert.Equal("PT10M", task.Xml.Descendants(Ns + "Duration").Single().Value);
        task.Settings.IdleSettings.Remove();
        Assert.False(task.Settings.IdleSettings.Exists);
        Assert.True(task.Settings.Exists);

        var month = new CalendarTrigger().ByMonth;
        month.LastDayOfMonth = true;
        month.DaysOfMonth = [5];
        month.DaysOfMonth = null;
        Assert.True(month.LastDayOfMonth);
        Assert.Empty(month.DaysOfMonth!);
        month.LastDayOfMonth = false;
        month.DaysOfMonth = null;
        Assert.Null(month.DaysOfMonth);
    }

    [Fact]
    public void Collections()
    {
        var task = new TaskDefinition();
        var action = new ExecAction { Command = "a" };
        task.Actions.Add(action);
        Assert.Throws<InvalidOperationException>(() => task.Actions.Add(action));
        Assert.Throws<InvalidOperationException>(() => new TaskDefinition().Actions.Add(action));
        Assert.Throws<ArgumentOutOfRangeException>(() => task.Actions[1]);
        Assert.Throws<ArgumentOutOfRangeException>(() => task.Actions[-1]);
        Assert.False(new TaskDefinition().Actions.Remove(action));
        foreach (var each in task.Actions)
        {
            Assert.True(task.Actions.Remove(each));
        }

        Assert.False(task.Actions.Remove(action));
        task.Actions.Add(action);
        task.Actions.Clear();
        Assert.Empty(task.Actions);
    }

    [Theory]
    [InlineData("")]
    [InlineData("<Task>")]
    [InlineData("<Task/>")]
    [InlineData("<Other xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'/>")]
    [InlineData("<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'>&secret;</Task>")]
    [InlineData("<!DOCTYPE Task><Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'/>")]
    [InlineData(
        "<!DOCTYPE Task [<!ENTITY secret SYSTEM 'file:///c:/secret'>]>"
            + "<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'>&secret;</Task>")]
    public void RefusesWhatIsNoTask(string xml)
    {
        var error = Assert.Throws<WireFormatException>(() => TaskDefinition.Parse(xml));
        Assert.DoesNotContain("secret", error.ToString());
    }

    [Fact]
    public void RefusesDeepElements()
    {
        TaskDefinition.Parse(Nested(100)).ToXml();
        Assert.Throws<WireFormatException>(() => TaskDefinition.Parse(Nested(200)));
        Assert.Throws<WireFormatException>(() => TaskDefinition.Parse(Nested(1_000_000)));

        static string Nested(int depth) =>
            $"<Task xmlns='{Ns}'>{string.Concat(Enumerable.Repeat("<a>", depth))}"
                + $"{string.Concat(Enumerable.Repeat("</a>", depth))}</Task>";
    }

    /// <summary>A value that is not valid throws when it is read, without its text, and may be replaced.</summary>
    [Fact]
    public void RefusesValues()
    {
        var task = TaskDefinition.Parse($"""
            <Task xmlns='{Ns}'>
              <RegistrationInfo><Date>secret</Date></RegistrationInfo>
              <Triggers><CalendarTrigger>
                <StartBoundary>2026-13-01T00:00:00</StartBoundary>
                <ScheduleByMonth><DaysOfMonth><Day>secret</Day></DaysOfMonth></ScheduleByMonth>
                <ScheduleByMonthDayOfWeek><Weeks><Week>5</Week></Weeks></ScheduleByMonthDayOfWeek>
              </CalendarTrigger></Triggers>
              <Settings>
                <Enabled>secret</Enabled><Priority>99999999999</Priority>
                <ExecutionTimeLimit>P99999999999D</ExecutionTimeLimit>
                <MultipleInstancesPolicy>1</MultipleInstancesPolicy><NetworkSettings><Id>secret</Id></NetworkSettings>
              </Settings>
            </Task>
            """);
        var trigger = (CalendarTrigger)task.Triggers[0];
        Func<object?>[] reads =
        [
            () => task.RegistrationInfo.Date,
            () => trigger.StartBoundary,
            () => trigger.ByMonth.DaysOfMonth,
            () => trigger.ByMonthDayOfWeek.Weeks,
            () => task.Settings.Enabled,
            () => task.Settings.Priority,
            () => task.Settings.ExecutionTimeLimit,
            () => task.Settings.MultipleInstancesPolicy,
            () => task.Settings.NetworkSettings.Id,
        ];
        Assert.All(reads, read => Assert.DoesNotContain("secret", Assert.Throws<WireFormatException>(read).ToString()));
        task.Settings.Enabled = true;
        Assert.True(task.Settings.Enabled);

        // Those of the caller.
        Assert.Throws<ArgumentException>(() => task.RegistrationInfo.Author = "a\0b");
        Assert.Throws<ArgumentException>(() => task.Version = "\uD800");
        Assert.Throws<ArgumentOutOfRangeException>(() => task.Settings.ExecutionTimeLimit = TimeSpan.FromSeconds(-1));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => task.Settings.MultipleInstancesPolicy = (TaskInstancesPolicy)9);
        Assert.Throws<ArgumentOutOfRangeException>(() => trigger.ByWeek.DaysOfWeek = (TaskDaysOfWeek)0x80);
        Assert.Throws<ArgumentOutOfRangeException>(() => trigger.ByMonthDayOfWeek.Weeks = (TaskWeeks)0x20);
        Assert.Null(task.RegistrationInfo.Author);
        Assert.False(trigger.ByWeek.Exists);
    }

    /// <summary>A mask of a program that used the objects of Windows means the same days, months and weeks.</summary>
    [Fact]
    public void MasksAreThoseOfWindows()
    {
        var trigger = new CalendarTrigger();
        trigger.ByMonthDayOfWeek.DaysOfWeek = (TaskDaysOfWeek)0x41;
        trigger.ByMonthDayOfWeek.Months = (TaskMonths)0x801;
        trigger.ByMonthDayOfWeek.Weeks = (TaskWeeks)0x9;
        Assert.Equal(
            ["1", "4", "Sunday", "Saturday", "January", "December"],
            trigger.ByMonthDayOfWeek.Xml!.Elements().SelectMany(e => e.Elements())
                .Select(e => e.Value.Length > 0 ? e.Value : e.Name.LocalName));
    }

    [Fact]
    public void TextComesBack()
    {
        var task = new TaskDefinition();
        task.RegistrationInfo.Description = "a\r\nb\tc <&> \U0001F600";
        var read = TaskDefinition.Parse(task.ToXml());
        Assert.Equal("a\r\nb\tc <&> \U0001F600", read.RegistrationInfo.Description);
    }

    /// <summary>
    /// A task with every type of trigger, all of them in the future or disabled. The live tests use it.
    /// </summary>
    internal static TaskDefinition AllTriggers()
    {
        var start = new DateTime(2099, 1, 1, 3, 0, 0);
        var delay = TimeSpan.FromMinutes(1);
        var daily = new CalendarTrigger { StartBoundary = start, RandomDelay = delay };
        daily.ByDay.DaysInterval = 2;
        var weekly = new CalendarTrigger { StartBoundary = start };
        weekly.ByWeek.DaysOfWeek = TaskDaysOfWeek.All;
        weekly.ByWeek.WeeksInterval = 1;
        var monthly = new CalendarTrigger { StartBoundary = start };
        monthly.ByMonth.Months = TaskMonths.January | TaskMonths.December;
        monthly.ByMonth.LastDayOfMonth = true;
        monthly.ByMonth.DaysOfMonth = [1, 31];
        var dayOfWeek = new CalendarTrigger { StartBoundary = start };
        dayOfWeek.ByMonthDayOfWeek.Months = TaskMonths.All;
        dayOfWeek.ByMonthDayOfWeek.DaysOfWeek = TaskDaysOfWeek.Tuesday;
        dayOfWeek.ByMonthDayOfWeek.Weeks = TaskWeeks.Second | TaskWeeks.Last;
        var time = new TimeTrigger
        {
            Id = "time",
            StartBoundary = start.ToUniversalTime(),
            EndBoundary = start.AddYears(1),
            RandomDelay = delay,
            ExecutionTimeLimit = TimeSpan.FromHours(1),
        };
        time.Repetition.StopAtDurationEnd = true;
        time.Repetition.Duration = TimeSpan.FromHours(2);
        time.Repetition.Interval = TimeSpan.FromMinutes(5);
        return new TaskDefinition
        {
            Triggers =
            {
                time,
                daily,
                weekly,
                monthly,
                dayOfWeek,
                new BootTrigger { Enabled = false, Delay = delay },
                new RegistrationTrigger { Enabled = false, Delay = delay },
                new IdleTrigger { Enabled = false },
                new LogonTrigger { Enabled = false, Delay = delay },
                new SessionStateChangeTrigger
                {
                    Enabled = false,
                    StateChange = TaskSessionStateChange.SessionLock,
                    Delay = delay,
                },
                new EventTrigger
                {
                    Enabled = false,
                    ValueQueries = [new TaskValueQuery("id", "Event/System/EventID")],
                    Delay = delay,
                    Subscription = "<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">"
                        + "*[System[EventID=1]]</Select></Query></QueryList>",
                },
            },
            Actions = { new ExecAction { Command = "cmd.exe", Arguments = "/c exit 3" } },
        };
    }
}
