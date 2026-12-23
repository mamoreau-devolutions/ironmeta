using System.Xml.Linq;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;
using Devolutions.IronMsrpc.Tests.Interfaces;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>The tasks that they create are in a folder of their own.</summary>
public class TaskSchedulerLiveTests
{
    private const string LocalSystem = "S-1-5-18";

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task ReadsTasks(SecurityPackage package)
    {
        await using var rpc = await RpcConnection.ConnectAsync(
            LiveServer.Host, TaskSchedulerService.Interface, LiveServer.OptionsFor(package));
        var client = new TaskSchedulerClient(rpc);
        Assert.True(await client.GetHighestVersionAsync() >= new Version(1, 2));
        Assert.Contains("Microsoft", await client.GetFoldersAsync());

        // The model reads every task of Windows, and writes it as it was.
        const string windows = @"\Microsoft\Windows";
        var folders = await client.GetFoldersAsync(windows);
        Assert.True(folders.Count > 10);
        var count = 0;
        foreach (var folder in folders)
        {
            foreach (var name in await client.GetTasksAsync($@"{windows}\{folder}", includeHidden: true))
            {
                var path = $@"{windows}\{folder}\{name}";
                var xml = await client.GetTaskXmlAsync(path);
                var task = TaskDefinition.Parse(xml);
                Assert.True(
                    XNode.DeepEquals(
                        XDocument.Parse(xml, LoadOptions.PreserveWhitespace),
                        XDocument.Parse(task.ToXml(), LoadOptions.PreserveWhitespace)),
                    path);
                ReadEverything(task);
                Assert.NotEmpty(task.Actions);
                Assert.Equal(task.Settings.Enabled ?? true, (await client.GetStatusAsync(path)).IsEnabled);
                await client.GetLastRunAsync(path);
                count++;
            }
        }

        Assert.True(count > 20, $"only {count} tasks");
        await FailsAsync(TaskSchedulerError.FileNotFound, () => client.GetTaskAsync(@"\no-such-task-ironmsrpc"));
        await FailsAsync(TaskSchedulerError.FileNotFound, () => client.GetTasksAsync(@"\no-such-folder-ironmsrpc"));
    }

    [SkippableFact]
    public Task CreatesAndDeletesFolders() => InFolderAsync(async (client, folder) =>
    {
        await FailsAsync(TaskSchedulerError.AlreadyExists, () => client.CreateFolderAsync(folder));
        Assert.Contains(folder[1..], await client.GetFoldersAsync());
        Assert.Empty(await client.GetFoldersAsync(folder));
        Assert.Empty(await client.GetTasksAsync(folder, includeHidden: true));
    });

    /// <summary>A task that runs <c>cmd /c exit 3</c> as Local System, only when asked.</summary>
    [SkippableFact]
    public Task RunsATask() => InFolderAsync(async (client, folder) =>
    {
        var path = $@"{folder}\run";
        var definition = NewTask(new ExecAction { Command = "cmd.exe", Arguments = "/c exit $(Arg0)" });

        // Validated only: nothing is registered.
        Assert.Equal(
            path,
            await client.RegisterTaskAsync(
                path, definition, TaskRegisterFlags.ValidateOnly, TaskLogonType.ServiceAccount),
            ignoreCase: true);
        await FailsAsync(TaskSchedulerError.FileNotFound, () => client.GetTaskAsync(path));

        // With an account: Windows takes the credentials, and refuses an account that does not exist.
        await ValidateAsync(
            LiveServer.Require("IRONMSRPC_TEST_USER"), LiveServer.Require("IRONMSRPC_TEST_PASSWORD"));
        await Assert.ThrowsAnyAsync<RpcException>(() => ValidateAsync(@".\ironmsrpc-nobody", "x"));
        await FailsAsync(TaskSchedulerError.FileNotFound, () => client.GetTaskAsync(path));

        Task<string> ValidateAsync(string user, string password)
        {
            var other = TaskDefinition.Parse(definition.ToXml());
            other.Principals[0].UserId = user;
            return client.RegisterTaskAsync(path, other.ToXml(), user, password, TaskRegisterFlags.ValidateOnly);
        }

        Assert.Equal(
            path,
            await client.RegisterTaskAsync(path, definition, logonType: TaskLogonType.ServiceAccount),
            ignoreCase: true);
        try
        {
            Assert.Equal(["run"], await client.GetTasksAsync(folder));
            await FailsAsync(
                TaskSchedulerError.AlreadyExists,
                () => client.RegisterTaskAsync(path, definition, logonType: TaskLogonType.ServiceAccount));
            Assert.Null(await client.GetLastRunAsync(path));
            Assert.Equal(new TaskStatusInfo(true, TaskState.Ready), await client.GetStatusAsync(path));
            await client.SetEnabledAsync(path, false);
            Assert.Equal(new TaskStatusInfo(false, TaskState.Disabled), await client.GetStatusAsync(path));
            Assert.False((await client.GetTaskAsync(path)).Settings.Enabled);
            await client.SetEnabledAsync(path, true);

            Assert.NotEqual(Guid.Empty, await client.RunAsync(path, ["3"]));
            TaskLastRun? last = null;
            for (var i = 0; i < 50 && last?.ReturnCode != 3; i++)
            {
                await Task.Delay(200);
                last = await client.GetLastRunAsync(path);
            }

            Assert.Equal(3u, last?.ReturnCode);

            // In the local time of the server, whose offset this does not know.
            Assert.Equal(DateTimeKind.Unspecified, last!.Time.Kind);
            Assert.InRange((DateTime.UtcNow - last.Time).Duration(), TimeSpan.Zero, TimeSpan.FromHours(15));
        }
        finally
        {
            await client.DeleteAsync(path);
        }

        await FailsAsync(TaskSchedulerError.FileNotFound, () => client.GetTaskAsync(path));
    });

    /// <summary>A task that is due every day at 3:00, from a day far away.</summary>
    [SkippableFact]
    public Task SaysWhenTasksAreDue() => InFolderAsync(async (client, folder) =>
    {
        var path = $@"{folder}\daily";
        var first = new DateTime(2100, 1, 1, 3, 0, 0);
        var xml = NewTask(new ExecAction { Command = "cmd.exe", Arguments = "/c exit 3" }).ToXml().Replace(
            "<Actions",
            "<Triggers><CalendarTrigger><StartBoundary>2100-01-01T03:00:00</StartBoundary><ScheduleByDay>"
                + "<DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers><Actions",
            StringComparison.Ordinal);
        await client.RegisterTaskAsync(path, xml, logonType: TaskLogonType.ServiceAccount);
        try
        {
            Assert.Equal(first, await client.GetNextRunAsync(path, DateTime.Now));
            Assert.Equal(first, await client.GetNextRunAsync(path, first.AddMinutes(-30)));
            Assert.Equal(first.AddDays(1), await client.GetNextRunAsync(path, first.AddMinutes(30)));
            Assert.Equal(
                [first, first.AddDays(1), first.AddDays(2)],
                await client.GetScheduledRunsAsync(path, null, first.AddDays(2.5), 100));
            Assert.Equal(2, (await client.GetScheduledRunsAsync(path, null, null, 2)).Count);
            Assert.Empty(await client.GetScheduledRunsAsync(path, null, first.AddDays(-1), 100));

            var (tasks, failures) = await client.GetAllTasksAsync(DateTime.Now, folder);
            Assert.Empty(failures);
            var task = Assert.Single(tasks);
            Assert.Equal((path, first), (task.Path, task.NextRun));
            Assert.Null(task.LastRun);
        }
        finally
        {
            await client.DeleteAsync(path);
        }
    });

    [SkippableFact]
    public async Task ReadsAllTasks()
    {
        await using var rpc = await RpcConnection.ConnectAsync(
            LiveServer.Host, TaskSchedulerService.Interface, LiveServer.Options);
        var (tasks, failures) = await new TaskSchedulerClient(rpc)
            .GetAllTasksAsync(DateTime.Now, includeHidden: true);
        Assert.True(tasks.Count > 50, $"only {tasks.Count} tasks");
        Assert.True(failures.Count * 10 < tasks.Count, string.Join(", ", failures));
        Assert.Contains(tasks, t => t.NextRun is not null);
        Assert.Contains(tasks, t => t.LastRun is not null);
    }

    /// <summary>The server accepts every type of trigger that the model writes, and gives them back.</summary>
    [SkippableFact]
    public Task RegistersAndUpdatesEveryTrigger() => InFolderAsync(async (client, folder) =>
    {
        var path = $@"{folder}\triggers";
        var definition = TaskSchedulerXmlTests.AllTriggers();
        definition.Settings.Enabled = false;
        definition.RegistrationInfo.Description = "Created by a test; safe to delete.";
        definition.Principals.Add(new TaskPrincipal { UserId = LocalSystem });
        await client.RegisterTaskAsync(path, definition, logonType: TaskLogonType.ServiceAccount);
        try
        {
            var task = await client.GetTaskAsync(path);
            Assert.False(task.Settings.Enabled);
            Assert.Equal(
                definition.Triggers.Select(t => t.Type).Order(), task.Triggers.Select(t => t.Type).Order());
            ReadEverything(task);
            var time = Assert.Single(task.Triggers.OfType<TimeTrigger>());
            Assert.Equal(TimeSpan.FromMinutes(5), time.Repetition.Interval);
            Assert.Equal(TimeSpan.FromHours(1), time.ExecutionTimeLimit);
            var month = Assert.Single(task.Triggers.OfType<CalendarTrigger>(), t => t.ByMonth.Exists).ByMonth;
            Assert.Equal([1, 31], month.DaysOfMonth);
            Assert.True(month.LastDayOfMonth);

            // What was read, changed and written, with a COM handler, which the server does not look for.
            foreach (var trigger in task.Triggers)
            {
                if (trigger is not TimeTrigger)
                {
                    task.Triggers.Remove(trigger);
                }
            }

            var classId = Guid.NewGuid();
            time.Repetition.Remove();
            task.RegistrationInfo.Description = "Changed by a test; safe to delete.";
            task.Actions.Add(new ComHandlerAction { ClassId = classId, Data = "<data>" });
            await client.RegisterTaskAsync(path, task, TaskRegisterFlags.Update, TaskLogonType.ServiceAccount);
            task = await client.GetTaskAsync(path);
            Assert.Equal("Changed by a test; safe to delete.", task.RegistrationInfo.Description);
            Assert.False(Assert.IsType<TimeTrigger>(Assert.Single(task.Triggers)).Repetition.Exists);
            Assert.Equal("/c exit 3", Assert.IsType<ExecAction>(task.Actions[0]).Arguments);
            var com = Assert.IsType<ComHandlerAction>(task.Actions[1]);
            Assert.Equal((classId, "<data>"), (com.ClassId, com.Data));
        }
        finally
        {
            await client.DeleteAsync(path);
        }
    });

    /// <summary>All the settings, and the principals, only validated.</summary>
    [SkippableFact]
    public async Task ValidatesDefinitions()
    {
        await using var rpc = await RpcConnection.ConnectAsync(
            LiveServer.Host, TaskSchedulerService.Interface, LiveServer.Options);
        var client = new TaskSchedulerClient(rpc);
        var path = $@"\ironmsrpc-test-{Guid.NewGuid():N}";
        var definition = NewTask(new ExecAction { Command = "cmd.exe" });
        definition.Version = "1.4";

        // A type of the SID of the process is only for Local Service and Network Service.
        definition.Principals[0].UserId = "S-1-5-19";
        definition.Principals[0].RequiredPrivileges = ["SeBackupPrivilege"];
        definition.Principals[0].ProcessTokenSidType = TaskProcessTokenSidType.Unrestricted;
        definition.RegistrationInfo.Date = DateTime.UtcNow;
        definition.RegistrationInfo.Author = "a";
        definition.RegistrationInfo.Source = "b";
        definition.RegistrationInfo.Version = "1.0";
        definition.RegistrationInfo.Documentation = "c";
        var settings = definition.Settings;
        settings.MultipleInstancesPolicy = TaskInstancesPolicy.Queue;
        settings.RestartOnFailure.Interval = TimeSpan.FromMinutes(1);
        settings.RestartOnFailure.Count = 3;
        settings.AllowHardTerminate = settings.StartWhenAvailable = settings.Enabled = settings.Hidden = true;
        settings.WakeToRun = settings.RunOnlyIfIdle = settings.Volatile = false;
        settings.IdleSettings.StopOnIdleEnd = settings.IdleSettings.RestartOnIdle = false;
        settings.IdleSettings.Duration = settings.IdleSettings.WaitTimeout = TimeSpan.FromMinutes(10);
        settings.RunOnlyIfNetworkAvailable = true;
        settings.NetworkSettings.Name = "net";
        settings.NetworkSettings.Id = Guid.NewGuid();
        settings.Priority = 7;
        settings.UseUnifiedSchedulingEngine = true;
        settings.DisallowStartOnRemoteAppSession = false;
        settings.MaintenanceSettings.Period = TimeSpan.FromDays(1);
        settings.MaintenanceSettings.Deadline = TimeSpan.FromDays(2);
        settings.MaintenanceSettings.Exclusive = false;
        await ValidateAsync();

        definition.Principals.Clear();
        definition.Principals.Add(
            new TaskPrincipal { GroupId = "S-1-5-32-545", RunLevel = TaskRunLevel.LeastPrivilege });
        await ValidateAsync();

        // The server says where a mistake is.
        settings.Priority = 11;
        var error = await Assert.ThrowsAsync<TaskXmlException>(ValidateAsync);
        Assert.Equal(("Priority", "11"), (error.ErrorInfo.Node, error.ErrorInfo.Value));
        await FailsAsync(TaskSchedulerError.FileNotFound, () => client.GetTaskAsync(path));

        Task ValidateAsync() => client.RegisterTaskAsync(path, definition, TaskRegisterFlags.ValidateOnly);
    }

    private static TaskDefinition NewTask(TaskAction action)
    {
        var task = new TaskDefinition
        {
            Principals = { new TaskPrincipal { Id = "Author", UserId = LocalSystem } },
            ActionsContext = "Author",
            Actions = { action },
        };
        task.RegistrationInfo.Description = "Created by a test; safe to delete.";
        task.Settings.AllowStartOnDemand = true;
        task.Settings.DisallowStartIfOnBatteries = task.Settings.StopIfGoingOnBatteries = false;
        task.Settings.ExecutionTimeLimit = TimeSpan.FromMinutes(1);
        return task;
    }

    /// <summary>Reads every value: none that Windows writes may be refused.</summary>
    private static void ReadEverything(TaskElement element)
    {
        foreach (var property in element.GetType().GetProperties())
        {
            if (property.GetIndexParameters().Length > 0 || property.Name == nameof(TaskElement.Xml))
            {
                continue;
            }

            switch (property.GetValue(element))
            {
                case TaskSection { Exists: false }:
                    break;
                case TaskElement child:
                    ReadEverything(child);
                    break;
                case IEnumerable<TaskElement> children:
                    foreach (var child in children)
                    {
                        ReadEverything(child);
                    }

                    break;
            }
        }
    }

    /// <summary>Runs a test in a new folder, and removes the folder.</summary>
    private static async Task InFolderAsync(Func<TaskSchedulerClient, string, Task> test)
    {
        await using var rpc = await RpcConnection.ConnectAsync(
            LiveServer.Host, TaskSchedulerService.Interface, LiveServer.Options);
        var client = new TaskSchedulerClient(rpc);
        var folder = $@"\ironmsrpc-test-{Guid.NewGuid():N}";
        await client.CreateFolderAsync(folder);
        try
        {
            await test(client, folder);
        }
        finally
        {
            await client.DeleteAsync(folder);
        }

        Assert.DoesNotContain(folder[1..], await client.GetFoldersAsync());
    }

    private static async Task FailsAsync(uint status, Func<Task> call) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<RpcException>(call)).Status);
}
