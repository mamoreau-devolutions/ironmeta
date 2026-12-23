using System.Collections.Concurrent;
using System.Management.Automation;
using System.Management.Automation.Remoting;
using System.Management.Automation.Runspaces;
using System.Net;
using System.Net.Security;
using System.Reflection;
using System.Runtime.Loader;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Automation.Tests;

using RunspacePool = System.Management.Automation.Runspaces.RunspacePool;

/// <summary>
/// An application that impersonates a Windows user while it uses PowerShell's own engine over our transports.
/// <see cref="WindowsUser.RunAsync"/> checks that the thread has its user back whenever a call returns.
/// </summary>
[SupportedOSPlatform("windows")]
public class ImpersonationTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Loads all assemblies first. The runtime loads them when code first needs them, as the user of the thread: the
    /// anonymous user may not read them, and the runtime keeps that failure for the rest of the process.
    /// </summary>
    static ImpersonationTests()
    {
        var names = new HashSet<string>();
        var assemblies = new Stack<Assembly>([typeof(ImpersonationTests).Assembly]);
        while (assemblies.TryPop(out var assembly))
        {
            foreach (var name in assembly.GetReferencedAssemblies())
            {
                if (names.Add(name.FullName))
                {
                    try
                    {
                        assemblies.Push(Assembly.Load(name));
                    }
                    catch (FileNotFoundException)
                    {
                        // The slim package leaves out what is not needed.
                    }
                }
            }
        }
    }

    private static readonly Func<Func<Task<object?>>, Task<object?>> AsProcess = static work => work();

    internal static Func<Func<Task<object?>>, Task<object?>> As(WindowsUserKind kind, bool flows) =>
        work => WindowsUser.RunAsync(kind, flows, work);

    /// <summary>Who runs the handlers of the application.</summary>
    internal sealed class Callers
    {
        public ConcurrentQueue<(string? User, TokenImpersonationLevel Level)> All { get; } = new();

        public void Note() => All.Enqueue(OperatingSystem.IsWindows() ? WindowsUser.Current : default);
    }

    /// <param name="pool">The pool.</param>
    /// <param name="command">
    /// One of the commands of <see cref="Exercise"/>; a real PowerShell, unlike that of the tests, gets the script of it.
    /// </param>
    private static PowerShell Create(RunspacePool pool, string command)
    {
        var shell = PowerShell.Create();
        shell.RunspacePool = pool;
        return ((WinRmConnectionInfo)pool.ConnectionInfo).ComputerName == TestShellServer.Name
            ? shell.AddCommand(command)
            : shell.AddScript(Exercise.Script(command));
    }

    private static async Task<object?> InvokeAsync(RunspacePool pool, Callers callers, string command, params object[] arguments)
    {
        using var shell = Create(pool, command);
        foreach (var argument in arguments)
        {
            shell.AddArgument(argument);
        }

        using var output = new PSDataCollection<PSObject>();
        output.DataAdded += (_, _) => callers.Note();
        shell.InvocationStateChanged += (_, _) => callers.Note();
        await shell.InvokeAsync<PSObject, PSObject>(null, output);
        return output[0].BaseObject;
    }

    internal static async Task UseAsync(
        Func<Func<Task<object?>>, Task<object?>> run, Func<WinRmConnectionInfo> info, Callers callers)
    {
        var host = new TestHost();
        host.Interface.Asked += (_, _) => callers.Note();
        using var pool = (RunspacePool)(await run(async () =>
        {
            var created = RunspaceFactory.CreateRunspacePool(1, 2, info(), host);
            await created.OpenAsync();
            return created;
        }).WaitAsync(Limit))!;
        Assert.Equal("text", await run(() => InvokeAsync(pool, callers, "echo", "text")).WaitAsync(Limit));
        var secret = new NetworkCredential("", "from the client").SecurePassword;
        var echoed = (SecureString)(await run(() => InvokeAsync(pool, callers, "echo", secret)).WaitAsync(Limit))!;
        Assert.Equal("from the client", new NetworkCredential("", echoed).Password);
        Assert.Equal("an answer", await run(() => InvokeAsync(pool, callers, "ask")).WaitAsync(Limit));
        Assert.Equal(20_100, await run(async () =>
        {
            using var shell = Create(pool, "sum");
            using var input = new PSDataCollection<int>(Enumerable.Range(1, 200));
            input.Complete();
            return (await shell.InvokeAsync(input))[0].BaseObject;
        }).WaitAsync(Limit));
        await run(async () =>
        {
            await Assert.ThrowsAsync<RemoteException>(() => InvokeAsync(pool, callers, "unknown"));
            return null;
        }).WaitAsync(Limit);
        await run(() =>
        {
            // Waits here, for both.
            Assert.InRange(pool.GetAvailableRunspaces(), 1, 2);
            pool.Close();
            return Task.FromResult<object?>(null);
        }).WaitAsync(Limit);
    }

    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false, 5, false)]
    [InlineData(WindowsUserKind.Anonymous, false, 5, false)]
    [InlineData(WindowsUserKind.LoggedOn, false, 5, false)]
    [InlineData(WindowsUserKind.Identified, true, 5, false)]
    [InlineData(WindowsUserKind.LoggedOn, true, 5, false)]
    [InlineData(WindowsUserKind.Identified, false, 5, true)]
    [InlineData(WindowsUserKind.Anonymous, false, 5, true)]
    [InlineData(WindowsUserKind.LoggedOn, false, 5, true)]
    [InlineData(WindowsUserKind.Identified, true, 5, true)]
    [InlineData(WindowsUserKind.LoggedOn, true, 5, true)]
    [InlineData(WindowsUserKind.Identified, true, 1, false)]
    public async Task Session_works_and_calls_the_application_as_the_caller(
        WindowsUserKind kind, bool flows, int connections, bool isTls)
    {
        SkipIfNotWindows();
        using var certificate = isTls ? TestShellServer.NewCertificate() : null;
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync))
        {
            Certificate = certificate is null ? null : SslStreamCertificateContext.Create(certificate, null, offline: true),
            RequireChannelBinding = isTls,
        };
        var callers = new Callers();
        WinRmConnectionInfo Info()
        {
            var options = server.Options(connections, WinRmAuthentication.Ntlm);
            return new(options with
            {
                Connection = options.Connection with
                {
                    TlsOptions = new()
                    {
                        CertificateValidationCallback = (_, given, _, _) =>
                        {
                            callers.Note();
                            return given?.GetCertHashString() == certificate?.Thumbprint;
                        },
                    },
                },
            });
        }

        await UseAsync(AsProcess, Info, callers);
        callers.All.Clear();
        var run = As(kind, flows);
        await UseAsync(run, Info, callers);
        var caller = ((string?, TokenImpersonationLevel Level))(await run(() => Task.FromResult<object?>(WindowsUser.Current)))!;
        if (flows)
        {
            Assert.Equal(caller, Assert.Single(callers.All.Distinct()));
        }
        else
        {
            // PowerShell calls some handlers on the caller's own thread.
            Assert.Subset(
                new HashSet<(string?, TokenImpersonationLevel)> { caller, WindowsUser.Current },
                new HashSet<(string?, TokenImpersonationLevel)>(callers.All));
        }

        Assert.Equal(0, ((WinRmShellService)server.Service).ShellCount);
    }

    /// <summary>
    /// PowerShell registers itself with Windows when it is first used. When that fails, for a user who may not, it does not
    /// work for the rest of the process.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.Anonymous)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public void First_use_of_PowerShell_may_be_another_users(WindowsUserKind kind)
    {
        SkipIfNotWindows();

        // Its own copy of these, which nobody has used yet.
        var here = typeof(ImpersonationTests).Assembly;
        string[] copied = [here.GetName().Name!, typeof(PowerShell).Assembly.GetName().Name!, typeof(WinRmConnectionInfo).Assembly.GetName().Name!];
        var context = new AssemblyLoadContext("unused", isCollectible: false);
        foreach (var name in copied)
        {
            context.LoadFromAssemblyPath(AssemblyLoadContext.Default.LoadFromAssemblyName(new AssemblyName(name)).Location);
        }

        var copy = context.LoadFromAssemblyName(here.GetName()).GetType(typeof(ImpersonationTests).FullName!)!;
        Assert.NotEqual(typeof(ImpersonationTests), copy);
        var error = copy.GetMethod(nameof(CreatePoolAs), BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [(int)kind]);
        Assert.Null(error);
    }

    /// <returns>The error, if any.</returns>
    private static string? CreatePoolAs(int kind)
    {
        string? error = null;
        WindowsUser.Run((WindowsUserKind)kind, () => error = Record.Exception(() => RunspaceFactory.CreateRunspacePool(
            1, 1, new TransportConnectionInfo("test", () => new OutOfProcessTransport(Stream.Null))).Dispose())?.ToString());
        return error;
    }

    /// <summary>A pool may be opened by one and used by others.</summary>
    [SkippableFact]
    public async Task Pipeline_calls_the_application_as_who_started_it()
    {
        SkipIfNotWindows();
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        var callers = new Callers();
        var host = new TestHost();
        host.Interface.Asked += (_, _) => callers.Note();
        var run = As(WindowsUserKind.LoggedOn, true);
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, new WinRmConnectionInfo(server.Options()), host);
        await pool.OpenAsync().WaitAsync(Limit);
        await InvokeAsync(pool, new Callers(), "ask").WaitAsync(Limit);
        Assert.Equal(TokenImpersonationLevel.None, Assert.Single(callers.All.Distinct()).Level);
        callers.All.Clear();

        var caller = ((string?, TokenImpersonationLevel))(await run(async () =>
        {
            await InvokeAsync(pool, callers, "ask");
            return WindowsUser.Current;
        }).WaitAsync(Limit))!;
        Assert.Equal(caller, Assert.Single(callers.All.Distinct()));
    }

    /// <summary>The current user is not one who can log in: that is an error, and nobody else logs in instead.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false, false)]
    [InlineData(WindowsUserKind.Anonymous, false, false)]
    [InlineData(WindowsUserKind.Identified, true, false)]
    [InlineData(WindowsUserKind.Identified, false, true)]
    [InlineData(WindowsUserKind.Anonymous, false, true)]
    [InlineData(WindowsUserKind.Identified, true, true)]
    public async Task Current_user_is_the_one_who_opens(WindowsUserKind kind, bool flows, bool isCreatedByProcess)
    {
        SkipIfNotWindows();
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        var options = server.Options(5, WinRmAuthentication.Ntlm);
        options = options with { Connection = options.Connection with { Credential = null, UseCurrentUser = true } };
        RunspacePool Create() => RunspaceFactory.CreateRunspacePool(1, 1, new WinRmConnectionInfo(options));

        // Loads what the thread needs.
        using (var other = Create())
        {
            await Record.ExceptionAsync(() => other.OpenAsync()).WaitAsync(Limit);
        }

        using var created = isCreatedByProcess ? Create() : null;
        var error = (Exception?)await As(kind, flows)(async () =>
        {
            using var pool = created is null ? Create() : null;
            return await Record.ExceptionAsync(() => (created ?? pool)!.OpenAsync());
        }).WaitAsync(Limit);
        var refused = Assert.IsType<SecurityContextException>(Assert.IsType<PSRemotingTransportException>(error).InnerException);
        Assert.Contains("impersonat", refused.Message, StringComparison.Ordinal);
    }

    /// <summary>The opposite: who made the pool does not matter.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task Pool_that_another_user_created_is_of_the_one_who_opens(WindowsUserKind kind, bool flows)
    {
        SkipIfNotWindows();
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        var factory = new Factory();
        var options = server.Options(5, WinRmAuthentication.Ntlm);
        options = options with
        {
            Connection = options.Connection with { Credential = null, UseCurrentUser = true, SecurityContextFactory = factory },
        };
        RunspacePool Create() => RunspaceFactory.CreateRunspacePool(1, 2, new WinRmConnectionInfo(options));
        Create().Dispose();
        using var pool = (RunspacePool)(await As(kind, flows)(() => Task.FromResult<object?>(Create())))!;
        await pool.OpenAsync().WaitAsync(Limit);
        Assert.Equal("text", await InvokeAsync(pool, new Callers(), "echo", "text").WaitAsync(Limit));

        // The transport keeps the user, and logs in as them by impersonating them: the other one can only be identified.
        Assert.Equal((WindowsUser.Current.User, TokenImpersonationLevel.Impersonation), Assert.Single(factory.Callers.All.Distinct()));
    }

    /// <summary>Notes who logs in, and does it with an account of the server.</summary>
    private sealed class Factory : ISecurityContextFactory
    {
        public Callers Callers { get; } = new();

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Callers.Note();
            return SspiSecurityContextFactory.Instance.CreateClient(new()
            {
                Package = options.Package,
                Credential = new NetworkCredential(TestShellServer.User, TestShellServer.Password),
                TargetName = options.TargetName,
                Sign = options.Sign,
                Encrypt = options.Encrypt,
            });
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    private static void SkipIfNotWindows() => Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");
}
