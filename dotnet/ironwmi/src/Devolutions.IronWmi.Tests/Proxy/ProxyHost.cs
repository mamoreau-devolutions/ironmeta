using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>A server whose account only the proxy knows, and a proxy with an account of its own.</summary>
internal sealed class ProxyHost : IAsyncDisposable
{
    public const string ServerUser = "service";
    public const string ServerPassword = "server secret";
    public const string Query = "SELECT * FROM Win32_Process";

    private TestServer? _proxy;

    public ProxyHost(WinRmServerOptions? server = null, Repository? repository = null)
    {
        Server = new TestServer(
            new WmiService(repository ?? TestRepository.CreateSmall()),
            server ?? TestServer.Options(ServerUser, ServerPassword));
    }

    public TestServer Server { get; }

    public TestServer Proxy => _proxy!;

    /// <summary>The server, for the proxy.</summary>
    public WinRmOptions Upstream => Server.Client(ServerUser, ServerPassword);

    /// <summary>The server by a name that does not resolve, which the proxy must not connect to by itself.</summary>
    public static WinRmOptions Unreachable => new()
    {
        ServerName = "winrm.invalid",
        Credential = new(ServerUser, ServerPassword),
        Authentication = WinRmAuthentication.Ntlm,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    public ProxyHost Start(IWinRmService proxy, WinRmServerOptions? options = null)
    {
        _proxy = new TestServer(proxy, options);
        return this;
    }

    public ProxyHost Start(IWinRmPolicy? policy = null, WinRmServerOptions? options = null) =>
        Start(new WinRmProxy(Upstream, policy), options);

    public WinRmClient Client(string user = "alice", string password = TestServer.Password) =>
        new(Proxy.Client(user, password));

    public async ValueTask DisposeAsync()
    {
        if (_proxy is not null)
        {
            await _proxy.DisposeAsync();
        }

        await Server.DisposeAsync();
    }
}
