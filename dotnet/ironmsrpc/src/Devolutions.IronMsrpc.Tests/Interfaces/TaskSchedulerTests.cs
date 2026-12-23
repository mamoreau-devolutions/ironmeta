using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Client;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-tsch</c>, with a server that the tests script call by call.
/// </summary>
public class TaskSchedulerTests
{
    private const uint MalformedXml = 0x8004_131A;

    private static readonly Guid Instance = new("0f8fad5b-d9cb-469f-a165-70867728950e");

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        Check("Empty", TaskSchedulerService.HighestVersion, default);
        Check("Enum", TaskSchedulerService.EnumFolders, (@"\A", 1u, 2u, 256u));
        Check("Enum", TaskSchedulerService.EnumTasks, (@"\A", 1u, 2u, 256u));
        Check("Retrieve", TaskSchedulerService.RetrieveTask, (@"\A\t", "", 0u));
        Check("LastRun", TaskSchedulerService.GetLastRunInfo, @"\A\t");
        var start = new SystemTime { Year = 2026, Month = 12, DayOfWeek = 2, Day = 22, Hour = 3 };
        Check("ScheduledRuntimes", TaskSchedulerService.ScheduledRuntimes, (@"\A\t", start, null, 0u, 5u));
        Check(
            "Register",
            TaskSchedulerService.RegisterTask,
            (
                @"\t",
                "<Task/>",
                (uint)TaskRegisterFlags.CreateOrUpdate,
                null,
                (uint)TaskLogonType.ServiceAccount,
                0u,
                null));
        Check(
            "RegisterWithoutPath",
            TaskSchedulerService.RegisterTask,
            (null, "<Task/>", (uint)TaskRegisterFlags.ValidateOnly, null, (uint)TaskLogonType.None, 0u, null));
        Check(
            "RegisterWithCredentials",
            TaskSchedulerService.RegisterTask,
            (
                @"\t",
                "<Task/>",
                (uint)TaskRegisterFlags.Create,
                null,
                (uint)TaskLogonType.Password,
                1u,
                [new TaskUserCredential { UserId = @"D\u", Password = "pass" }]));
        Check(
            "Run",
            TaskSchedulerService.Run,
            (@"\t", 2u, ["one", "two2"], (uint)TaskRunFlags.UseSessionId, 2u, null));
        Check("RunWithoutArguments", TaskSchedulerService.Run, (@"\t", 0u, null, 0u, 0u, null));
        Check("Delete", TaskSchedulerService.Delete, (@"\t", 0u));
        Check("CreateFolder", TaskSchedulerService.CreateFolder, (@"\A", null, 0u));
        Check("GetTaskInfo", TaskSchedulerService.GetTaskInfo, (@"\t", TaskSchedulerService.FlagState));
        Check("EnableTask", TaskSchedulerService.EnableTask, (@"\t", true));

        void Check<TRequest, TResponse>(string name, RpcOperation<TRequest, TResponse> operation, TRequest request)
        {
            var expected = TaskSchedulerVectors.Get(name, syntax);
            Assert.Equal(expected, operation.Request.Encode(syntax, request));
            Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
            CheckHostile(operation.Request, syntax, expected);
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Responses(NdrSyntax syntax)
    {
        var page = Check(TaskSchedulerService.EnumTasks, (2, 2, ["Microsoft", "Other"], TaskSchedulerError.False));
        Assert.True(page.Names is ["Microsoft", "Other"]);
        Assert.Equal((2u, TaskSchedulerError.False), (page.StartIndex, page.Status));

        var time = new SystemTime { Year = 2026, Month = 12, Day = 20 };
        Assert.Equal((time, 0u, 0u), Check(TaskSchedulerService.GetLastRunInfo, (time, 0u, 0u)));

        var (count, times, more) = Check(
            TaskSchedulerService.ScheduledRuntimes, (2u, [time, time with { Day = 21 }], TaskSchedulerError.False));
        Assert.Equal((2u, TaskSchedulerError.False), (count, more));
        Assert.Equal([time, time with { Day = 21 }], times!);

        var error = new TaskXmlErrorInfo { Line = 3, Column = 7, Node = "Exec" };
        Assert.Equal((null, error, 0x8004_1318), Check(TaskSchedulerService.RegisterTask, (null, error, 0x8004_1318)));

        Assert.Equal(("<Task/>", 0u), Check(TaskSchedulerService.RetrieveTask, ("<Task/>", 0u)));
        Assert.Equal((Instance, 0u), Check(TaskSchedulerService.Run, (Instance, 0u)));
        Assert.Equal((true, 3u, 0u), Check(TaskSchedulerService.GetTaskInfo, (true, 3u, 0u)));

        TResponse Check<TRequest, TResponse>(RpcOperation<TRequest, TResponse> operation, TResponse response)
        {
            var stub = operation.Response.Encode(syntax, response);
            CheckHostile(operation.Response, syntax, stub);
            return operation.Response.Decode(syntax, stub);
        }
    }

    [Fact]
    public void SystemTimes()
    {
        var time = new SystemTime
        {
            Year = 2026,
            Month = 2,
            Day = 28,
            Hour = 23,
            Minute = 59,
            Second = 58,
            Milliseconds = 7,
        };
        Assert.Equal(new DateTime(2026, 2, 28, 23, 59, 58, 7), time.ToDateTime(DateTimeKind.Unspecified));
        Assert.Equal(time with { DayOfWeek = 6 }, SystemTime.FromDateTime(new DateTime(2026, 2, 28, 23, 59, 58, 7)));
        Assert.Equal(DateTimeKind.Utc, time.ToDateTime(DateTimeKind.Utc)!.Value.Kind);
        Assert.Null((time with { Day = 29 }).ToDateTime(DateTimeKind.Utc));
        Assert.Null((time with { Month = 13 }).ToDateTime(DateTimeKind.Utc));
        Assert.Null((time with { Hour = 24 }).ToDateTime(DateTimeKind.Utc));
        Assert.Null((time with { Year = 10000 }).ToDateTime(DateTimeKind.Utc));
        Assert.Null(new SystemTime().ToDateTime(DateTimeKind.Utc));
    }

    [Fact]
    public async Task ListsByPages()
    {
        await using var server = await Scheduler.StartAsync();
        var version = server.Client.GetHighestVersionAsync();
        await server.AnswerAsync(TaskSchedulerService.HighestVersion, (0x0001_0006u, 0u));
        Assert.Equal(new Version(1, 6), await version);

        var folders = server.Client.GetFoldersAsync();
        var request = await server.AnswerAsync(
            TaskSchedulerService.EnumFolders, (2, 2, ["A", "B"], TaskSchedulerError.False));
        Assert.Equal((@"\", 0u, 0u, 256u), request);
        request = await server.AnswerAsync(TaskSchedulerService.EnumFolders, (3, 1, ["C"], 0));
        Assert.Equal(2u, request.StartIndex);
        Assert.Equal(["A", "B", "C"], await folders);

        var tasks = server.Client.GetTasksAsync(@"\A", includeHidden: true);
        request = await server.AnswerAsync(TaskSchedulerService.EnumTasks, (0, 0, null, 0));
        Assert.Equal((@"\A", TaskSchedulerService.EnumHidden), (request.Path, request.Flags));
        Assert.Empty(await tasks);
    }

    /// <summary>A server that never moves on: the Rust client asked for ever, and kept every page.</summary>
    [Theory]
    [InlineData(0u, "A")]
    [InlineData(5u, null)]
    public async Task AStuckEnumerationEnds(uint start, string? name)
    {
        await using var server = await Scheduler.StartAsync();
        var tasks = server.Client.GetTasksAsync();
        await server.AnswerAsync(TaskSchedulerService.EnumTasks, (start, 1, [name], TaskSchedulerError.False));
        Assert.Equal(TaskSchedulerError.False, (await Assert.ThrowsAsync<RpcException>(() => tasks)).Status);
    }

    [Fact]
    public async Task Registers()
    {
        await using var server = await Scheduler.StartAsync();

        // Validated only: the server returns no path, which the Rust client reported as a failure.
        var register = server.Client.RegisterTaskAsync(@"\Checked", "<Task/>", TaskRegisterFlags.ValidateOnly);
        await server.AnswerAsync(TaskSchedulerService.RegisterTask, (null, null, 0));
        Assert.Equal(@"\Checked", await register);

        // Registered, with a reservation: another failure.
        register = server.Client.RegisterTaskAsync(@"\NoBatch", "<Task/>");
        await server.AnswerAsync(
            TaskSchedulerService.RegisterTask, (@"\NoBatch", null, TaskSchedulerError.BatchLogonProblem));
        Assert.Equal(@"\NoBatch", await register);

        // Without a path, the server names the task. No path in the answer is a mistake then.
        var definition = new TaskDefinition { Actions = { new ExecAction { Command = "a.exe" } } };
        register = server.Client.RegisterTaskAsync(null, definition);
        var request = await server.AnswerAsync(TaskSchedulerService.RegisterTask, (@"\{1}", null, 0));
        Assert.Equal(@"\{1}", await register);
        Assert.Equal((null, null), (request.Path, request.Sddl));
        Assert.Equal((0u, null), (request.CredentialCount, request.Credentials));
        Assert.Equal(definition.ToXml(), request.Xml);
        register = server.Client.RegisterTaskAsync(null, definition);
        await server.AnswerAsync(TaskSchedulerService.RegisterTask, (null, null, 0));
        await Assert.ThrowsAsync<WireFormatException>(() => register);

        // The value that is wrong may be a command line, with a secret.
        register = server.Client.RegisterTaskAsync(@"\Bad", "<NotATask/>");
        await server.AnswerAsync(
            TaskSchedulerService.RegisterTask,
            (null, new TaskXmlErrorInfo { Line = 1, Column = 9, Node = "Arguments", Value = "hunter2" }, MalformedXml));
        var error = await Assert.ThrowsAsync<TaskXmlException>(() => register);
        Assert.Equal((RpcError.Status, MalformedXml), (error.Error, error.Status));
        Assert.Contains("line 1, column 9", error.Message);
        Assert.DoesNotContain("hunter2", error.ToString());
        Assert.Equal("hunter2", error.ErrorInfo.Value);

        register = server.Client.RegisterTaskAsync(@"\Bad", "<Task/>");
        await server.AnswerAsync(TaskSchedulerService.RegisterTask, (null, null, TaskSchedulerError.AlreadyExists));
        Assert.Equal(
            TaskSchedulerError.AlreadyExists, (await Assert.ThrowsAsync<RpcException>(() => register)).Status);
    }

    /// <summary>The password of the account of a task is only sent sealed, and whole.</summary>
    [Fact]
    public async Task RegistersWithAPassword()
    {
        const string xml = "<Task/>";
        (uint Count, uint LogonType, string? User, string? Password)? received = null;
        var service = new RpcService(TaskSchedulerService.Interface).Serve(TaskSchedulerService.RegisterTask, (_, r) =>
        {
            received = (r.CredentialCount, r.LogonType, r.Credentials?[0].UserId, r.Credentials?[0].Password);
            return (r.Path, null, 0u);
        });
        await using (var plain = await TestServer.ConnectAsync(service))
        {
            var client = new TaskSchedulerClient(plain);
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => client.RegisterTaskAsync(@"\t", xml, @"D\u", "pass"));
            Assert.Null(received);
        }

        var options = new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };
        await using var rpc = await TestServer.ConnectAsync(
            new RpcServer([service], options),
            TestServer.Authenticated(new BindConfig(TaskSchedulerService.Interface)));
        var sealing = new TaskSchedulerClient(rpc);
        await Assert.ThrowsAsync<ArgumentException>(() => sealing.RegisterTaskAsync(@"\t", xml, @"D\u", "pa\0ss"));
        Assert.Null(received);
        Assert.Equal(@"\t", await sealing.RegisterTaskAsync(@"\t", xml, @"D\u", "pass"));
        Assert.Equal((1u, (uint)TaskLogonType.Password, @"D\u", "pass"), received);
    }

    [Fact]
    public async Task ReadsAndRuns()
    {
        const string path = @"\A\t";
        await using var server = await Scheduler.StartAsync();
        var client = server.Client;

        var task = client.GetTaskAsync(path);
        await server.AnswerAsync(
            TaskSchedulerService.RetrieveTask, ($"<Task xmlns='{TaskElement.Namespace}' version='1.4'/>", 0u));
        Assert.Equal("1.4", (await task).Version);
        task = client.GetTaskAsync(path);
        await server.AnswerAsync(TaskSchedulerService.RetrieveTask, (null, TaskSchedulerError.FileNotFound));
        Assert.Equal(TaskSchedulerError.FileNotFound, (await Assert.ThrowsAsync<RpcException>(() => task)).Status);
        task = client.GetTaskAsync(path);
        await server.AnswerAsync(TaskSchedulerService.RetrieveTask, (null, 0));
        await Assert.ThrowsAsync<WireFormatException>(() => task);

        var time = new SystemTime { Year = 2026, Month = 12, Day = 20, Hour = 8 };
        var last = client.GetLastRunAsync(path);
        await server.AnswerAsync(TaskSchedulerService.GetLastRunInfo, (time, 0x8007_0002u, 0u));
        Assert.Equal(new TaskLastRun(new DateTime(2026, 12, 20, 8, 0, 0), 0x8007_0002), await last);

        // Never run, said in two ways, and a date that does not exist.
        last = client.GetLastRunAsync(path);
        await server.AnswerAsync(
            TaskSchedulerService.GetLastRunInfo, (new SystemTime(), 0u, TaskSchedulerError.TaskHasNotRun));
        Assert.Null(await last);
        last = client.GetLastRunAsync(path);
        await server.AnswerAsync(TaskSchedulerService.GetLastRunInfo, (new SystemTime(), 0u, 0u));
        Assert.Null(await last);
        last = client.GetLastRunAsync(path);
        await server.AnswerAsync(TaskSchedulerService.GetLastRunInfo, (time with { Month = 13 }, 0u, 0u));
        await Assert.ThrowsAsync<WireFormatException>(() => last);

        var status = client.GetStatusAsync(path);
        await server.AnswerAsync(TaskSchedulerService.GetTaskInfo, (false, (uint)TaskState.Disabled, 0u));
        Assert.Equal(new TaskStatusInfo(false, TaskState.Disabled), await status);

        var enable = client.SetEnabledAsync(path, true);
        Assert.Equal((path, true), await server.AnswerAsync(TaskSchedulerService.EnableTask, 0u));
        await enable;

        var run = client.RunAsync(path, ["--once"], TaskRunFlags.UserSid, user: "S-1-5-18");
        var request = await server.AnswerAsync(TaskSchedulerService.Run, (Instance, 0u));
        Assert.Equal(Instance, await run);
        Assert.True(request.Arguments is ["--once"]);
        Assert.Equal((1u, 8u, 0u, "S-1-5-18"), (request.Count, request.Flags, request.SessionId, request.User));
        run = client.RunAsync(path);
        request = await server.AnswerAsync(TaskSchedulerService.Run, (default, TaskSchedulerError.AccessDenied));
        await Assert.ThrowsAsync<RpcException>(() => run);
        Assert.Equal((0u, null), (request.Count, request.Arguments));

        var folder = client.CreateFolderAsync(@"\A");
        Assert.Equal((@"\A", null, 0u), await server.AnswerAsync(TaskSchedulerService.CreateFolder, 0u));
        await folder;
        var delete = client.DeleteAsync(path);
        Assert.Equal((path, 0u), await server.AnswerAsync(TaskSchedulerService.Delete, 0u));
        await delete;
    }

    [Fact]
    public async Task SaysWhenTasksAreDue()
    {
        const string path = @"\A\t";
        await using var server = await Scheduler.StartAsync();
        var client = server.Client;
        var due = new DateTime(2026, 12, 22, 3, 0, 0);
        var time = SystemTime.FromDateTime(due);

        var runs = client.GetScheduledRunsAsync(path, due, due.AddDays(9), 2);
        var request = await server.AnswerAsync(
            TaskSchedulerService.ScheduledRuntimes, (2u, [time, time with { Day = 23 }], TaskSchedulerError.False));
        Assert.Equal([due, due.AddDays(1)], await runs);
        Assert.Equal((path, time, 31, 0u, 2u), (
            request.Path, request.Start, (int)request.End!.Day, request.Flags, request.Requested));

        foreach (var none in new[] { TaskSchedulerError.NoMoreRuns, TaskSchedulerError.NotScheduled, 0u })
        {
            var next = client.GetNextRunAsync(path, due);
            request = await server.AnswerAsync(TaskSchedulerService.ScheduledRuntimes, (0u, null, none));
            Assert.Null(await next);
            Assert.Equal((null, 1u), (request.End, request.Requested));
        }

        runs = client.GetScheduledRunsAsync(path, null, null, 1);
        await server.AnswerAsync(TaskSchedulerService.ScheduledRuntimes, (0u, null, TaskSchedulerError.AccessDenied));
        await Assert.ThrowsAsync<RpcException>(() => runs);
        runs = client.GetScheduledRunsAsync(path, null, null, 1);
        await server.AnswerAsync(TaskSchedulerService.ScheduledRuntimes, (1u, [time with { Month = 0 }], 0u));
        await Assert.ThrowsAsync<WireFormatException>(() => runs);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.GetScheduledRunsAsync(path, null, null, 0));
    }

    /// <summary>Every task of a tree, but for a task and a folder that the server refuses.</summary>
    [Fact]
    public async Task ListsAllTasks()
    {
        var due = new DateTime(2026, 12, 22, 3, 0, 0);
        var service = new RpcService(TaskSchedulerService.Interface)
            .Serve(TaskSchedulerService.EnumFolders, (_, r) => r.Path == @"\"
                ? (0u, 2u, ["A", "Closed"], 0u)
                : (0u, 0u, null, r.Path == @"\Closed" ? TaskSchedulerError.AccessDenied : 0u))
            .Serve(TaskSchedulerService.EnumTasks, (_, r) => r.Path switch
            {
                @"\" => (0u, 2u, ["one", "secret"], 0u),
                @"\A" => (0u, 1u, ["two"], 0u),
                _ => (0u, 0u, null, TaskSchedulerError.AccessDenied),
            })
            .Serve(TaskSchedulerService.RetrieveTask, (_, r) => r.Path == @"\secret"
                ? (null, TaskSchedulerError.AccessDenied)
                : ($"<Task n='{r.Path}'/>", 0u))
            .Serve(TaskSchedulerService.GetTaskInfo, (_, r) => (true, (uint)TaskState.Ready, 0u))
            .Serve(TaskSchedulerService.ScheduledRuntimes, (_, r) => r.Path == @"\one"
                ? (1u, [r.Start! with { Day = 24 }], 0u)
                : (0u, null, TaskSchedulerError.NotScheduled))
            .Serve(TaskSchedulerService.GetLastRunInfo, (_, _) => (new(), 0u, TaskSchedulerError.TaskHasNotRun));
        await using var rpc = await TestServer.ConnectAsync(service);

        var (tasks, failures) = await new TaskSchedulerClient(rpc).GetAllTasksAsync(due);
        var ready = new TaskStatusInfo(true, TaskState.Ready);
        Assert.Equal(
            [
                new TaskOverview(@"\one", @"<Task n='\one'/>", ready, due.AddDays(2), null),
                new TaskOverview(@"\A\two", @"<Task n='\A\two'/>", ready, null, null),
            ],
            tasks);
        Assert.Equal([@"\secret", @"\Closed", @"\Closed"], failures.Select(f => f.Path));
        Assert.All(failures, f => Assert.Equal(TaskSchedulerError.AccessDenied, f.Error.Status));
    }

    /// <summary>Truncated or changed, a stub throws nothing but a <see cref="WireFormatException"/>.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var length = 0; length < stub.Length; length++)
        {
            Try(stub[..length]);
        }

        for (var i = 0; i < stub.Length; i++)
        {
            foreach (var value in new byte[] { 0, 1, 0x7F, 0xFF })
            {
                byte[] changed = [.. stub];
                changed[i] = value;
                Try(changed);
            }
        }

        void Try(byte[] bytes)
        {
            try
            {
                parameters.Decode(syntax, bytes);
            }
            catch (WireFormatException)
            {
            }
        }
    }

    private sealed class Scheduler(RpcClient rpc, ScriptedServer server) : IAsyncDisposable
    {
        public TaskSchedulerClient Client { get; } = new(rpc);

        public static async Task<Scheduler> StartAsync()
        {
            var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(TaskSchedulerService.Interface));
            return new Scheduler(rpc, server);
        }

        public async Task<TRequest> AnswerAsync<TRequest, TResponse>(
            RpcOperation<TRequest, TResponse> operation, TResponse response)
        {
            var pdu = await server.ReceiveAsync();
            Assert.Equal(operation.Opnum, Assert.IsType<Request>(pdu.Body).Opnum);
            await server.RespondAsync(pdu.CallId, operation.Response.Encode(NdrSyntax.Ndr64, response));
            return operation.Request.Decode(NdrSyntax.Ndr64, pdu.StubData.ToArray());
        }

        public async ValueTask DisposeAsync()
        {
            await server.DisposeAsync();
            await rpc.DisposeAsync();
        }
    }
}
