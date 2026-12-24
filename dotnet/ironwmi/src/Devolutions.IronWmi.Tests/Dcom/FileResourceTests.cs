using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Dcom.ServerClasses;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>The resources of a file server, as in Rust's <c>common/resources.rs</c>.</summary>
public class FileResourceTests
{
    private const string Time = "20261224120000.000000+000";

    /// <summary>All kinds.</summary>
    private static readonly FileNotification[] Notifications =
    [
        new() { Kind = FileNotificationKind.Event, EventLevel = FileEventLevel.Warning, Body = "Full" },
        new()
        {
            Kind = FileNotificationKind.Mail,
            MailTo = "[Admin Email]",
            Subject = "Full",
            Body = "[Quota Path]",
        },
        new()
        {
            Kind = FileNotificationKind.Command,
            Command = @"C:\Tools\tell.exe",
            Arguments = "[Quota Path]",
            WorkingDirectory = @"C:\Tools",
            Account = FileCommandAccount.LocalService,
            TimeLimit = TimeSpan.FromMinutes(5),
            LogsErrors = true,
            Interval = TimeSpan.FromMinutes(30),
        },
        new()
        {
            Kind = FileNotificationKind.Report,
            Reports = [StorageReportKind.DuplicateFiles, StorageReportKind.QuotaUsage],
            MailTo = "eve@contoso.com",
        },
    ];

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

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ChangesQuotas(WmiTransport transport)
    {
        const string Path = @"D:\Home\bob";
        var server = CreateServer();
        await using var host = await server.StartAsync(transport);
        var resources = new FileResourceManager(host.Client);
        QuotaThreshold[] thresholds = [new(80, []), new(100, Notifications)];
        var settings = new QuotaSettings
        {
            Description = "Bob",
            Limit = 5UL << 30,
            IsSoft = true,
            Thresholds = thresholds,
        };
        var quota = await resources.CreateQuotaAsync(Path, settings);
        Assert.Equal((Path, 5UL << 30, true), (quota.Path, quota.Limit, quota.IsSoft));
        Assert.Equivalent(thresholds, quota.Thresholds, true);
        await Assert.ThrowsAnyAsync<Exception>(() => resources.CreateQuotaAsync(Path, settings));
        await resources.ChangeQuotaAsync(quota, new() { Limit = 6UL << 30, IsDisabled = true });
        await resources.ChangeQuotaAsync(quota, new());
        var changed = (await resources.GetQuotasAsync()).Single(q => q.Path == Path);
        Assert.Equal((6UL << 30, true, "Bob"), (changed.Limit, changed.IsDisabled, changed.Description));
        Assert.Equivalent(thresholds, changed.Thresholds, true);
        await resources.ResetQuotaAsync(quota, "Home");
        await resources.RecountQuotaAsync(quota);
        await resources.DeleteQuotaAsync(quota);
        Assert.Single(await resources.GetQuotasAsync());

        var template = await resources.CreateQuotaTemplateAsync("Small", new() { Limit = 1 << 20, Thresholds = thresholds });
        Assert.Equal(1UL << 20, template.Limit);
        await resources.ChangeQuotaTemplateAsync(template, new() { IsSoft = true }, TemplateUpdate.UpdateMatching);
        template = (await resources.GetQuotaTemplatesAsync()).Single(t => t.Name == "Small");
        Assert.Equal((true, true), (template.IsSoft, template.Row.GetValue<bool>("UpdateDerivedMatching")));
        await resources.DeleteQuotaTemplateAsync(template);
        Assert.Single(await resources.GetQuotaTemplatesAsync());

        var auto = await resources.CreateAutoQuotaAsync(@"E:\", "Home");
        Assert.Equal("Home", auto.Template);
        await resources.ChangeAutoQuotaAsync(auto, "Small", TemplateUpdate.UpdateAll);
        Assert.Equal("Small", (await resources.GetAutoQuotasAsync()).Single(q => q.Path == @"E:\").Template);
        await resources.DeleteAutoQuotaAsync(auto);
        Assert.Single(await resources.GetAutoQuotasAsync());
        Assert.Equal([$"{Path} Reset Template=Home", $"{Path} Update"], server.Calls);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ChangesFileScreens(WmiTransport transport)
    {
        var server = CreateServer();
        await using var host = await server.StartAsync(transport);
        var resources = new FileResourceManager(host.Client);
        var group = await resources.CreateFileGroupAsync("Sounds", new() { Included = ["*.mp3", "*.ogg"] });
        await resources.ChangeFileGroupAsync(group, new() { Excluded = ["alarm*"] });
        group = (await resources.GetFileGroupsAsync()).Single(g => g.Name == "Sounds");
        Assert.Equal(["*.mp3", "*.ogg"], group.Included);
        Assert.Equal(["alarm*"], group.Excluded);
        await resources.ChangeFileGroupAsync(group, new() { Excluded = [] });
        group = (await resources.GetFileGroupsAsync()).Single(g => g.Name == group.Name);
        Assert.Empty(group.Excluded);

        var screen = await resources.CreateFileScreenAsync(@"E:\", new()
        {
            Template = "No images",
            Groups = ["Images", "Sounds"],
            IsActive = true,
            Notifications = Notifications,
        });
        Assert.Equal(("No images", 2, true), (screen.Template, screen.Groups.Count, screen.IsActive));
        Assert.Equivalent(Notifications, screen.Notifications, true);
        await resources.ChangeFileScreenAsync(screen, new() { IsActive = false });
        Assert.False((await resources.GetFileScreensAsync()).Single(s => s.Path == @"E:\").IsActive);
        await resources.ResetFileScreenAsync(screen, "No images");
        await resources.DeleteFileScreenAsync(screen);
        Assert.Single(await resources.GetFileScreensAsync());

        var template = await resources.CreateFileScreenTemplateAsync(
            "Quiet", new() { Groups = ["Sounds"], Notifications = Notifications });
        await resources.ChangeFileScreenTemplateAsync(template, new() { IsActive = true });
        Assert.True((await resources.GetFileScreenTemplatesAsync()).Single(t => t.Name == "Quiet").IsActive);
        await resources.DeleteFileScreenTemplateAsync(template);
        Assert.Single(await resources.GetFileScreenTemplatesAsync());

        var exception = await resources.CreateFileScreenExceptionAsync(@"E:\Music", new() { Groups = ["Sounds"] });
        await resources.ChangeFileScreenExceptionAsync(exception, new() { Description = "Music" });
        exception = (await resources.GetFileScreenExceptionsAsync()).Single(e => e.Path == @"E:\Music");
        Assert.Equal(("Music", "Sounds"), (exception.Description, Assert.Single(exception.Groups)));
        await resources.DeleteFileScreenExceptionAsync(exception);
        Assert.Single(await resources.GetFileScreenExceptionsAsync());
        await resources.DeleteFileGroupAsync(group);
        Assert.Single(await resources.GetFileGroupsAsync());
        Assert.Equal([@"E:\ Reset Template=No images"], server.Calls);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ChangesReports(WmiTransport transport)
    {
        var server = CreateServer();
        await using var host = await server.StartAsync(transport);
        var resources = new FileResourceManager(host.Client);
        var schedule = new StorageReportSchedule
        {
            Time = new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero),
            DaysOfMonth = [1, -1],
            TimeLimit = TimeSpan.FromMinutes(150),
        };
        var report = await resources.CreateReportAsync("Monthly", new()
        {
            Folders = [@"D:\Home", @"E:\"],
            Kinds = [StorageReportKind.LargeFiles],
            Formats = [StorageReportFormat.Html, StorageReportFormat.Xml],
            Schedule = schedule,
            Others = [("LargeFileMinimum", 1L << 30)],
        });
        Assert.Equal((2, 1, 2), (report.Folders.Count, report.Kinds.Count, report.Formats.Count));
        Assert.Equivalent(schedule with { TimeLimit = TimeSpan.FromHours(3) }, report.Schedule, true);
        Assert.Equal(1UL << 30, report.Row.GetValue<ulong>("LargeFileMinimum"));
        await resources.ChangeReportAsync(report, new() { MailTo = "eve@contoso.com" });
        Assert.Equal("eve@contoso.com", (await resources.GetReportsAsync()).Single(r => r.Name == "Monthly").MailTo);
        await resources.RunReportAsync(report);
        await resources.StopReportAsync(report);
        await resources.DeleteReportAsync(report);
        Assert.Single(await resources.GetReportsAsync());
        Assert.Equal(["Monthly Start Queue=false", "Monthly Stop"], server.Calls);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ChangesTheSettingsOfTheServer(WmiTransport transport)
    {
        var server = CreateServer();
        await using var host = await server.StartAsync(transport);
        var resources = new FileResourceManager(host.Client);
        var settings = await resources.GetSettingsAsync();
        Assert.Equal(
            ("mail.contoso.com", "srv@contoso.com", "eve@contoso.com;bob@contoso.com"),
            (settings.MailServer, settings.MailFrom, settings.Administrators));
        Assert.Equal([60, 30, 20, 10], new[]
        {
            settings.MailInterval, settings.EventInterval, settings.CommandInterval, settings.ReportInterval,
        }.Select(i => i.TotalMinutes));
        Assert.Equal(
            (@"C:\StorageReports\Incident", @"C:\StorageReports\Scheduled", @"C:\StorageReports\Interactive"),
            (settings.IncidentFolder, settings.ScheduledFolder, settings.OnDemandFolder));
        Assert.False(settings.RecordsScreenedFiles);

        await resources.ChangeSettingsAsync(settings, new()
        {
            MailServer = "smtp.contoso.com",
            MailInterval = TimeSpan.FromSeconds(270),
            OnDemandFolder = @"E:\Reports",
            RecordsScreenedFiles = true,
            Others = [("ReportLimitMaxFile", 50)],
        });
        await resources.ChangeSettingsAsync(settings, new());
        var changed = await resources.GetSettingsAsync();
        Assert.Equal(("smtp.contoso.com", TimeSpan.FromMinutes(5)), (changed.MailServer, changed.MailInterval));
        Assert.Equal((@"E:\Reports", true), (changed.OnDemandFolder, changed.RecordsScreenedFiles));
        Assert.Equal(50, changed.Row.GetValue<int>("ReportLimitMaxFile"));
        Assert.Equal((settings.MailFrom, settings.EventInterval), (changed.MailFrom, changed.EventInterval));
        Assert.Empty(server.Calls);

        await resources.SendTestMailAsync("eve@contoso.com");
        Assert.Equal(["MSFT_FSRMSettings SendTestEmail ToEmailAddress=eve@contoso.com"], server.Calls);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ListsClassificationAndManagementJobs(WmiTransport transport)
    {
        await using var host = await CreateServer().StartAsync(transport);
        var resources = new FileResourceManager(host.Client);
        var property = Assert.Single(await resources.GetClassificationPropertiesAsync());
        Assert.Equal(
            ("Secrecy", "How secret", ClassificationPropertyKind.OrderedList),
            (property.Name, property.DisplayName, property.Kind));
        var rule = Assert.Single(await resources.GetClassificationRulesAsync());
        Assert.Equal(
            ("Secrecy", "High", "Content Classifier", true),
            (rule.Property, rule.Value, rule.Mechanism, rule.IsDisabled));
        Assert.Equal([@"D:\Home"], rule.Folders);
        var job = Assert.Single(await resources.GetFileManagementJobsAsync());
        Assert.Equal(("Old files", StorageReportState.Idle, 1), (job.Name, job.State, job.Folders.Count));
        Assert.Equal(new FileManagementAction(FileManagementActionKind.Expire, @"E:\Old", "", ""), job.Action);
        Assert.Equal([DayOfWeek.Sunday, DayOfWeek.Wednesday], job.Schedule!.DaysOfWeek);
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
            ],
            Method("Reset", false, ["Template:string"], []),
            Method("Update", false, [], []));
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
            ],
            Method("Reset", false, ["Template:string"], []));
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
                "ReportFormat:uint32[]", "LargeFileMinimum:uint64", "MailTo:string", "Schedule:string<MSFT_FSRMScheduledTask>", "Status:uint32",
                "LastRun:datetime", "LastReportPath:string", "LastError:string",
            ],
            Method("Start", false, ["Queue:boolean", "RunDuration:sint32"], []),
            Method("Stop", false, [], []));
        server.AddClass(
            "MSFT_FSRMSettings",
            [
                "*Server:string", "SmtpServer:string", "FromEmailAddress:string", "AdminEmailAddress:string",
                "EmailNotificationLimit:sint32", "EventNotificationLimit:sint32", "CommandNotificationLimit:sint32",
                "ReportNotificationLimit:sint32", "ReportLimitMaxFile:sint32", "ReportLocationIncident:string",
                "ReportLocationScheduled:string", "ReportLocationOnDemand:string", "ReportFileScreenAuditEnable:boolean",
            ],
            Method("SendTestEmail", true, ["ToEmailAddress:string"], []));
        server.AddClass(
            "MSFT_FSRMClassificationPropertyDefinition",
            [
                "*Name:string", "DisplayName:string", "Description:string", "Type:uint32",
            ]);
        server.AddClass(
            "MSFT_FSRMClassificationRule",
            [
                "*Name:string", "Description:string", "Disabled:boolean", "Property:string", "PropertyValue:string",
                "Namespace:string[]", "ClassificationMechanism:string",
            ]);
        server.AddClass(
            "MSFT_FSRMFMJAction",
            [
                "Type:uint32", "ExpirationFolder:string", "Command:string", "CommandParameters:string",
            ]);
        server.AddClass(
            "MSFT_FSRMFileManagementJob",
            [
                "*Name:string", "Description:string", "Namespace:string[]", "Disabled:boolean",
                "Action:string<MSFT_FSRMFMJAction>", "Schedule:string<MSFT_FSRMScheduledTask>", "LastError:string",
                "Status:uint32", "LastRun:datetime", "LastReportPath:string",
            ]);
        foreach (var (className, method) in new[]
        {
            ("MSFT_FSRMQuota", "Reset"),
            ("MSFT_FSRMQuota", "Update"),
            ("MSFT_FSRMFileScreen", "Reset"),
            ("MSFT_FSRMStorageReport", "Start"),
            ("MSFT_FSRMStorageReport", "Stop"),
            ("MSFT_FSRMSettings", "SendTestEmail"),
        })
        {
            server.Repository.OnMethod(FileResourceManager.Namespace, className, method, call =>
            {
                server.Record(call.Target?.Text("Path") ?? call.Target?.Text("Name") ?? className, method, call.Input);
                return [("ReturnValue", Value.Text("0"))];
            });
        }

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
        server.Add(
            "MSFT_FSRMSettings",
            ("Server", "SRV"),
            ("SmtpServer", "mail.contoso.com"),
            ("FromEmailAddress", "srv@contoso.com"),
            ("AdminEmailAddress", "eve@contoso.com;bob@contoso.com"),
            ("EmailNotificationLimit", "60"),
            ("EventNotificationLimit", "30"),
            ("CommandNotificationLimit", "20"),
            ("ReportNotificationLimit", "10"),
            ("ReportLimitMaxFile", "1000"),
            ("ReportLocationIncident", @"C:\StorageReports\Incident"),
            ("ReportLocationScheduled", @"C:\StorageReports\Scheduled"),
            ("ReportLocationOnDemand", @"C:\StorageReports\Interactive"),
            ("ReportFileScreenAuditEnable", "false"));
        server.Add(
            "MSFT_FSRMClassificationPropertyDefinition", ("Name", "Secrecy"), ("DisplayName", "How secret"), ("Type", "1"));
        Add(New(
            "MSFT_FSRMClassificationRule",
            ("Name", "Wages"),
            ("Disabled", "true"),
            ("Property", "Secrecy"),
            ("PropertyValue", "High"),
            ("ClassificationMechanism", "Content Classifier")).With("Namespace", List(@"D:\Home")));
        Add(New("MSFT_FSRMFileManagementJob", ("Name", "Old files"), ("Status", "1"))
            .With("Namespace", List(@"D:\Home"))
            .With("Action", new Value.InstanceValue(New("MSFT_FSRMFMJAction", ("Type", "1"), ("ExpirationFolder", @"E:\Old"))))
            .With("Schedule", new Value.InstanceValue(New("MSFT_FSRMScheduledTask", ("Time", Time)).With("Weekly", List("0", "3")))));
        return server;

        void Add(Instance instance) => server.Repository.Add(FileResourceManager.Namespace, instance);
    }
}
