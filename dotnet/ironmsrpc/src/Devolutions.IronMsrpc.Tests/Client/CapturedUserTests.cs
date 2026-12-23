using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Tests.NamedPipes;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronMsrpc.Tests.Client;

/// <summary>
/// Connections of the current Windows user that are opened later, when the application impersonates another one: here the
/// anonymous user, whom any process may impersonate. They end where the context is created; what counts is who asks for it.
/// </summary>
[SupportedOSPlatform("windows")]
public class CapturedUserTests
{
    private static readonly SyntaxId Interface = Epm.Interface;

    static CapturedUserTests() => LoadAssemblies();

    /// <summary>
    /// Loads all assemblies first. The runtime loads them when code first needs them, as the user of the thread: the
    /// anonymous user may not read them, and the runtime keeps that failure for the rest of the process.
    /// </summary>
    internal static void LoadAssemblies()
    {
        var names = new HashSet<string>();
        var assemblies = new Stack<Assembly>([typeof(CapturedUserTests).Assembly]);
        while (assemblies.TryPop(out var assembly))
        {
            foreach (var name in assembly.GetReferencedAssemblies())
            {
                if (names.Add(name.FullName))
                {
                    assemblies.Push(Assembly.Load(name));
                }
            }
        }
    }

    [SkippableFact]
    public async Task AConnectionIsOfItsUser()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        var users = new Users();
        var options = Options(users);
        var captured = options.WithCapturedUser();
        using var anonymous = GetAnonymousToken();
        await WindowsIdentity.RunImpersonatedAsync(anonymous, async () =>
        {
            await EndsAsync(() => RpcConnection.ConnectAsync("server", 1, Interface, captured));
            await EndsAsync(() => RpcConnection.ConnectAsync("server", 1, Interface, options));
        });
        await EndsAsync(() => RpcConnection.ConnectAsync("server", 1, Interface, options));
        Assert.Equal([Users.Own, Users.Anonymous, Users.Own], users.Seen);
    }

    [SkippableFact]
    public async Task ADcomClientIsOfTheUserWhoMadeIt()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        var users = new Users();
        await using var client = new DcomClient("server", Options(users));
        using var anonymous = GetAnonymousToken();
        await WindowsIdentity.RunImpersonatedAsync(
            anonymous, () => EndsAsync(() => client.ActivateAsync(Guid.NewGuid(), Guid.NewGuid())));
        Assert.Equal([Users.Own], users.Seen);
    }

    /// <summary>The user is for the SMB session too.</summary>
    [SkippableFact]
    public async Task ANamedPipeIsOfItsUser()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        using var smb = new SmbPipes((_, _) => Task.CompletedTask, Server.EchoService.Alice);
        var users = new Users();
        var options = new RpcConnectionOptions { UseCurrentUser = true, Contexts = users };
        var captured = options.WithCapturedUser();
        var smbOptions = smb.ClientOptions with { SecurityContextFactory = users };
        using var anonymous = GetAnonymousToken();
        await WindowsIdentity.RunImpersonatedAsync(anonymous, async () =>
        {
            await EndsAsync(() => PipeConnection.ConnectAsync("server", SmbPipes.Name, Interface, captured, smbOptions));
            await EndsAsync(() => PipeConnection.ConnectAsync("server", SmbPipes.Name, Interface, options, smbOptions));
        });
        Assert.Equal([Users.Own, Users.Anonymous], users.Seen);
    }

    [SkippableFact]
    public async Task AChannelToAnRpcProxyIsOfItsUser()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        var users = new Users();
        var options = new HttpProxyOptions
        {
            Proxy = new Uri("http://proxy.example.com"),
            Server = "server",
            UseCurrentUser = true,
            Connector = new MemoryConnector(),
            SecurityContextFactory = users,
        };
        var captured = options.WithCapturedUser();
        using var anonymous = GetAnonymousToken();
        await WindowsIdentity.RunImpersonatedAsync(anonymous, async () =>
        {
            await EndsAsync(() => captured.OpenAsync("RPC_IN_DATA", default));
            await EndsAsync(() => HttpTransport.ConnectProxyAsync(options));
        });
        Assert.Equal([Users.Own, Users.Anonymous], users.Seen);
    }

    [Fact]
    public void OnlyTheCurrentUserIsCaptured()
    {
        var options = new RpcConnectionOptions { UseCurrentUser = true };
        var captured = options.WithCapturedUser();
        Assert.Null(options.CapturedUser);
        Assert.Equal(OperatingSystem.IsWindows(), captured.CapturedUser is not null);
        Assert.Same(captured, captured.WithCapturedUser());
        var account = new RpcConnectionOptions { Credential = Server.EchoService.Alice };
        Assert.Same(account, account.WithCapturedUser());
    }

    private static RpcConnectionOptions Options(Users users) =>
        new() { UseCurrentUser = true, Connector = new MemoryConnector(), Contexts = users };

    private static Task EndsAsync(Func<Task> connect) =>
        Assert.ThrowsAsync<ContextException>(() => connect().WaitAsync(Server.EchoService.Limit));

    internal static SafeAccessTokenHandle GetAnonymousToken()
    {
        // On a thread of its own, which ends with the impersonation.
        SafeAccessTokenHandle? token = null;
        var thread = new Thread(() =>
        {
            if (ImpersonateAnonymousToken(GetCurrentThread())
                && OpenThreadToken(GetCurrentThread(), MaximumAllowed, true, out var opened))
            {
                token = opened;
            }
        });
        thread.Start();
        thread.Join();
        return token ?? throw new InvalidOperationException("could not impersonate the anonymous user");
    }

    private const uint MaximumAllowed = 0x0200_0000;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetCurrentThread();

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ImpersonateAnonymousToken(nint thread);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool OpenThreadToken(nint thread, uint access, bool asSelf, out SafeAccessTokenHandle token);

    private sealed class ContextException : Exception;

    /// <summary>Remembers who asks for a context, and gives none.</summary>
    private sealed class Users : ISecurityContextFactory
    {
        public const string Own = "own";
        public const string Anonymous = "anonymous";

        public List<string> Seen { get; } = [];

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Assert.True(options.UseCurrentUser);
            using var identity = WindowsIdentity.GetCurrent();
            Seen.Add(identity.IsAnonymous ? Anonymous : Own);
            throw new ContextException();
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    private sealed class MemoryConnector : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            new(new ConnectedStream(DuplexStream.Create().Item1));
    }
}
