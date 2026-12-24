using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Dcom.ServerClasses;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>The resources of a file server, as in Rust's <c>common/resources.rs</c>.</summary>
public class FileResourceTests
{
    private const string Time = "20261224120000.000000+000";

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ListsEverything(WmiTransport transport)
    {
        await using var host = await CreateServer().StartAsync(transport);
        var resources = new FileResourceManager(host.Client);
        var quota = Assert.Single(await resources.GetQuotasAsync());
        Assert.Equal((@"D:\Home\eve", 10UL << 30, 1024UL, 2048UL), (quota.Path, quota.Limit, quota.Usage, quota.PeakUsage));
        Assert.Equal((true, false, false), (quota.MatchesTemplate, quota.IsSoft, quota.IsDisabled));
        Assert.Equal([(85u, 0), (100u, 2)], quota.Thresholds.Select(t => (t.Percentage, t.Notifications.Count)));
        var notifications = quota.Thresholds[1].Notifications;
        Assert.Equal(
            (FileNotificationKind.Event, FileEventLevel.Error, "Full", TimeSpan.FromHours(1)),
            (notifications[0].Kind, notifications[0].EventLevel, notifications[0].Body, notifications[0].Interval));
        Assert.Equal(
            (FileNotificationKind.Mail, "[Admin Email]", null),
            (notifications[1].Kind, notifications[1].MailTo, notifications[1].Interval));

        var template = Assert.Single(await resources.GetQuotaTemplatesAsync());
        Assert.Equal(("Home", true), (template.Name, template.IsSoft));
        var auto = Assert.Single(await resources.GetAutoQuotasAsync());
        Assert.Equal((@"D:\Home", true), (auto.Path, auto.IsDisabled));
        var group = Assert.Single(await resources.GetFileGroupsAsync());
        Assert.Equal(["*.jpg", "*.png"], group.Included);
        Assert.Equal(["logo*"], group.Excluded);

        var screen = Assert.Single(await resources.GetFileScreensAsync());
        Assert.Equal((true, "", 1), (screen.IsActive, screen.Template, screen.Notifications.Count));
        Assert.Equal(["Images"], screen.Groups);
        var screenTemplate = Assert.Single(await resources.GetFileScreenTemplatesAsync());
        Assert.Equal(("No images", false), (screenTemplate.Name, screenTemplate.IsActive));
        Assert.Equal(@"D:\Home\eve", Assert.Single(await resources.GetFileScreenExceptionsAsync()).Path);

        // Without a kind that it does not know.
        var report = Assert.Single(await resources.GetReportsAsync());
        Assert.Equal([StorageReportKind.LargeFiles, StorageReportKind.DuplicateFiles], report.Kinds);
        Assert.Equal([StorageReportFormat.DynamicHtml, StorageReportFormat.Csv], report.Formats);
        Assert.Equal((StorageReportState.Queued, @"D:\Home"), (report.State, Assert.Single(report.Folders)));
        Assert.NotNull(report.Schedule);
        Assert.Equal([DayOfWeek.Sunday, DayOfWeek.Wednesday], report.Schedule.DaysOfWeek);
        Assert.Equal(TimeSpan.FromHours(2), report.Schedule.TimeLimit);
        Assert.Equal(new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero), report.Schedule.Time);
        Assert.Equal(report.LastRun, report.Schedule.Time);
    }

    private static Value.ArrayValue List(params string[] items) => new([.. items.Select(Value.Text)]);

    private static Value.ArrayValue Objects(params Instance[] items) => new([.. items.Select(i => new Value.InstanceValue(i))]);

    private static ServerClasses CreateServer()
    {
        var server = new ServerClasses(FileResourceManager.Namespace);
        server.AddClass(
            "MSFT_FSRMAction",
            [
                "Type:uint32", "MailTo:string", "MailCC:string", "MailBCC:string", "Subject:string", "Body:string",
                "EventType:uint32", "Command:string", "WorkingDirectory:string", "CommandParameters:string",
                "SecurityLevel:uint32", "KillTimeOut:sint32", "ShouldLogError:boolean", "ReportTypes:uint32[]",
                "RunLimitInterval:sint32",
            ]);
        server.AddClass(
            "MSFT_FSRMQuotaThreshold",
            [
                "Percentage:uint32", "Action:string<MSFT_FSRMAction>[]",
            ]);
        server.AddClass(
            "MSFT_FSRMScheduledTask",
            [
                "Time:datetime", "RunDuration:sint32", "Weekly:uint32[]", "Monthly:sint32[]",
            ]);
        server.AddClass(
            "MSFT_FSRMQuota",
            [
                "*Path:string", "Description:string", "Size:uint64", "SoftLimit:boolean", "Disabled:boolean",
                "Template:string", "MatchesTemplate:boolean", "Usage:uint64", "PeakUsage:uint64",
                "Threshold:string<MSFT_FSRMQuotaThreshold>[]",
            ]);
        server.AddClass(
            "MSFT_FSRMQuotaTemplate",
            [
                "*Name:string", "Description:string", "Size:uint64", "SoftLimit:boolean", "UpdateDerived:boolean",
                "UpdateDerivedMatching:boolean", "Threshold:string<MSFT_FSRMQuotaThreshold>[]",
            ]);
        server.AddClass(
            "MSFT_FSRMAutoQuota",
            [
                "*Path:string", "Size:uint64", "SoftLimit:boolean", "Disabled:boolean", "Template:string",
                "UpdateDerived:boolean", "UpdateDerivedMatching:boolean", "Threshold:string<MSFT_FSRMQuotaThreshold>[]",
            ]);
        server.AddClass(
            "MSFT_FSRMFileGroup",
            [
                "*Name:string", "Description:string", "IncludePattern:string[]", "ExcludePattern:string[]",
            ]);
        server.AddClass(
            "MSFT_FSRMFileScreen",
            [
                "*Path:string", "Description:string", "IncludeGroup:string[]", "Active:boolean",
                "Notification:string<MSFT_FSRMAction>[]", "Template:string", "MatchesTemplate:boolean",
            ]);
        server.AddClass(
            "MSFT_FSRMFileScreenTemplate",
            [
                "*Name:string", "Description:string", "IncludeGroup:string[]", "Active:boolean",
                "Notification:string<MSFT_FSRMAction>[]", "UpdateDerived:boolean", "UpdateDerivedMatching:boolean",
            ]);
        server.AddClass(
            "MSFT_FSRMFileScreenException",
            [
                "*Path:string", "Description:string", "IncludeGroup:string[]",
            ]);
        server.AddClass(
            "MSFT_FSRMStorageReport",
            [
                "*Name:string", "Namespace:string[]", "Interactive:boolean", "ReportType:uint32[]",
                "ReportFormat:uint32[]", "MailTo:string", "Schedule:string<MSFT_FSRMScheduledTask>", "Status:uint32",
                "LastRun:datetime", "LastReportPath:string", "LastError:string",
            ]);
        var mail = New(
            "MSFT_FSRMAction",
            ("Type", "2"),
            ("MailTo", "[Admin Email]"),
            ("Subject", "Full"),
            ("Body", "[Quota Path] is full"),
            ("RunLimitInterval", "-1"));
        var log = New("MSFT_FSRMAction", ("Type", "1"), ("EventType", "3"), ("Body", "Full"), ("RunLimitInterval", "60"));
        Add(New(
            "MSFT_FSRMQuota",
            ("Path", @"D:\Home\eve"),
            ("Size", "10737418240"),
            ("SoftLimit", "false"),
            ("Template", "Home"),
            ("MatchesTemplate", "true"),
            ("Usage", "1024"),
            ("PeakUsage", "2048")).With("Threshold", Objects(
                New("MSFT_FSRMQuotaThreshold", ("Percentage", "85")),
                New("MSFT_FSRMQuotaThreshold", ("Percentage", "100")).With("Action", Objects(log, mail)))));
        server.Add("MSFT_FSRMQuotaTemplate", ("Name", "Home"), ("Size", "10737418240"), ("SoftLimit", "true"));
        server.Add("MSFT_FSRMAutoQuota", ("Path", @"D:\Home"), ("Template", "Home"), ("Disabled", "true"));
        Add(New("MSFT_FSRMFileGroup", ("Name", "Images"))
            .With("IncludePattern", List("*.jpg", "*.png"))
            .With("ExcludePattern", List("logo*")));
        Add(New("MSFT_FSRMFileScreen", ("Path", @"D:\Home"), ("Active", "true"))
            .With("IncludeGroup", List("Images"))
            .With("Notification", Objects(mail)));
        Add(New("MSFT_FSRMFileScreenTemplate", ("Name", "No images"), ("Active", "false"))
            .With("IncludeGroup", List("Images")));
        Add(New("MSFT_FSRMFileScreenException", ("Path", @"D:\Home\eve")).With("IncludeGroup", List("Images")));
        Add(New(
            "MSFT_FSRMStorageReport",
            ("Name", "Weekly"),
            ("Status", "2"),
            ("LastRun", Time),
            ("LastReportPath", @"C:\StorageReports\Scheduled"))
            .With("Namespace", List(@"D:\Home"))
            .With("ReportType", List("1", "8", "99"))
            .With("ReportFormat", List("1", "4"))
            .With("Schedule", new Value.InstanceValue(
                New("MSFT_FSRMScheduledTask", ("Time", Time), ("RunDuration", "2")).With("Weekly", List("0", "3")))));
        return server;

        void Add(Instance instance) => server.Repository.Add(FileResourceManager.Namespace, instance);
    }
}
