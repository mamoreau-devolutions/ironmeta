using System.Buffers;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>Who a Windows login is for, and how it fails.</summary>
public sealed class WindowsLoginTests
{
    private static readonly SspiCredentials CurrentUser = new() { UseCurrentUser = true };

    /// <summary>
    /// Loads all assemblies first. The runtime loads them when code first needs them, as the user of the thread: the
    /// anonymous user may not read them, and the runtime keeps that failure for the rest of the process.
    /// </summary>
    static WindowsLoginTests() => LoadAssemblies();

    /// <inheritdoc cref="WindowsLoginTests()"/>
    internal static void LoadAssemblies()
    {
        var names = new HashSet<string>();
        var assemblies = new Stack<Assembly>([typeof(WindowsLoginTests).Assembly]);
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

    /// <summary>What goes wrong with the security package is an error of the login, with its status.</summary>
    [Theory]
    [InlineData(SecurityError.LogonDenied, 0x8009030Cu)]
    [InlineData(SecurityError.NoAuthority, 0x80090311u)]
    [InlineData(SecurityError.UnknownTarget, 0x80090303u)]
    [InlineData(SecurityError.TimeSkew, 0x80090324u)]
    [InlineData(SecurityError.InvalidToken, 0u)]
    public async Task Failures_are_SqlExceptions(SecurityError kind, uint status)
    {
        await using var server = Start();
        var failure = new SecurityContextException(kind, "it does not work", status);
        var options = new ClientOptions
        {
            CertificateValidation = (_, _, _, _) => true,
            SecurityContextFactory = new Factory(_ => throw failure),
        };
        foreach (var async in new[] { true, false })
        {
            var error = await Assert.ThrowsAsync<SqlException>(() => ConnectAsync(
                server, new SspiCredentials { UserName = "alice", Password = "Secr3t" }, options, async));
            Assert.Same(failure, error.InnerException);
            Assert.Equal(status, error.SecurityStatus);
            Assert.Equal(0, error.Number);
            Assert.False(error.IsConnectionError);
            Assert.StartsWith("Failed to generate SSPI context: it does not work", error.Message);
            Assert.DoesNotContain("Secr3t", error.ToString());
        }
    }

    /// <summary>
    /// A provider of the application gets the same parameters at each step of a login, a new name when it does not know one,
    /// and its errors are those of the login.
    /// </summary>
    [Fact]
    public async Task A_provider_makes_the_tokens()
    {
        await using var server = Start();
        var port = server.DataSource.Split(',')[1];
        await using var memory = new MemoryListener(server.ServeAsync);
        var config = SqlConfig.FromConnectionString(
            $@"Server=localhost\instance,{port};Database=db;TrustServerCertificate=True;Domain=D;User ID=alice;Password=Secr3t;Integrated Security=SSPI");
        foreach (var async in new[] { true, false })
        {
            var asked = new List<SspiAuthenticationParameters>();
            var options = new ClientOptions
            {
                StreamConnector = memory,
                SspiContextProvider = new Provider((token, parameters) =>
                {
                    Assert.Empty(token);
                    asked.Add(parameters);
                    return asked.Count == 1 ? null : throw new InvalidDataException("no such user");
                }),
            };
            var error = await Assert.ThrowsAsync<SqlException>(() => Client.Connect(async, config, options, default).AsTask());
            Assert.Equal("Failed to generate SSPI context: no such user", error.Message);
            Assert.IsType<InvalidDataException>(error.GetBaseException());
            Assert.Equal([port, "instance"], asked.Select(parameters => parameters.Resource.Split(':')[1]));
            Assert.All(asked, parameters => Assert.Equal(
                ("localhost", @"D\alice", "Secr3t", "db"),
                (parameters.ServerName, parameters.UserId, parameters.Password, parameters.DatabaseName)));

            asked.Clear();
            var current = config with { Credentials = new SqlCredentials.Integrated(CurrentUser) };
            await Assert.ThrowsAsync<SqlException>(() => Client.Connect(async, current, options, default).AsTask());
            Assert.All(asked, parameters => Assert.Equal((null, null), (parameters.UserId, parameters.Password)));

            // The provider would not know that it was given.
            var kdc = config with
            {
                Credentials = new SqlCredentials.Integrated(new() { UserName = "alice", KdcUrl = "https://gateway.example.com/KdcProxy" }),
            };
            await Assert.ThrowsAsync<NotSupportedException>(() => Client.Connect(async, kdc, options, default).AsTask());
        }
    }

    [SkippableTheory]
    [InlineData("")]
    [InlineData("Authentication=Kerberos")]
    public async Task Says_how_to_get_a_ticket(string settings)
    {
        Skip.If(OperatingSystem.IsWindows(), "Linux and macOS only");
        Skip.If(Environment.GetEnvironmentVariable("KRB5CCNAME") is not null, "there may be a ticket");
        await using var server = Start();
        await using var memory = new MemoryListener(server.ServeAsync);
        var config = SqlConfig.FromConnectionString(
            $"Server=localhost,{server.DataSource.Split(',')[1]};TrustServerCertificate=True;Integrated Security=SSPI;{settings}");
        foreach (var async in new[] { true, false })
        {
            var error = await Assert.ThrowsAsync<SqlException>(
                () => Client.Connect(async, config, new() { StreamConnector = memory }, default).AsTask());
            Assert.StartsWith("Failed to generate SSPI context: ", error.Message, StringComparison.Ordinal);
            Assert.Contains("kinit", error.Message, StringComparison.Ordinal);
        }
    }

    /// <summary>The status is in the message once, whoever wrote it there.</summary>
    [Theory]
    [InlineData("no")]
    [InlineData("no (0x8009030C)")]
    public void The_status_is_told_once(string message)
    {
        const uint LogonDenied = 0x8009030C;
        var error = SqlErrors.Authentication("db", new InvalidOperationException(message), LogonDenied);
        Assert.Equal("Failed to generate SSPI context: no (0x8009030C)", error.Message);
        Assert.Equal(LogonDenied, error.SecurityStatus);
    }

    /// <summary>
    /// The current user can log in to a named instance whose second name only the KDC knows: the system tells that it does not
    /// know the first.
    /// </summary>
    [SkippableFact]
    public async Task Tries_the_next_name_of_the_server_for_the_current_user()
    {
        Skip.If(!OperatingSystem.IsWindows(), "Windows only");
        var asked = new List<ClientSecurityOptions>();
        await using var server = Start();
        var port = server.DataSource.Split(',')[1];
        var config = SqlConfig.FromConnectionString($@"Server=localhost\instance,{port};TrustServerCertificate=True") with
        {
            Credentials = new SqlCredentials.Integrated(CurrentUser),
        };
        await using var memory = new MemoryListener(server.ServeAsync);
        var options = new ClientOptions
        {
            StreamConnector = memory,
            SecurityContextFactory = new Factory(security =>
            {
                asked.Add(security);
                return DispatchProxy.Create<ISecurityContext, UnknownTarget>();
            }),
        };
        await Assert.ThrowsAsync<SqlException>(() => Client.ConnectAsync(config, options));
        Assert.Equal([port, "instance"], asked.Select(security => security.TargetName.Split(':')[1]));
        Assert.All(asked, security => Assert.True(security.UseCurrentUser));
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    public async Task A_blank_user_is_not_the_current_one(string user)
    {
        await using var server = Start();
        foreach (var backend in Enum.GetValues<SecurityBackend>())
        {
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => ConnectAsync(server, new SspiCredentials { UserName = user, Backend = backend }));
        }

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => ConnectAsync(server, CurrentUser with { UserName = "alice" }));
    }

    /// <summary>What the system would leave out is refused, rather than ignored.</summary>
    [Fact]
    public async Task The_current_user_has_no_KDC_to_choose()
    {
        await using var server = Start();
        await Assert.ThrowsAsync<NotSupportedException>(
            () => ConnectAsync(server, CurrentUser with { KdcUrl = "tcp://dc.example.com" }));
        await Assert.ThrowsAsync<NotSupportedException>(
            () => ConnectAsync(server, CurrentUser with { Backend = SecurityBackend.Portable }));
    }

    /// <summary>The shared library logs in as the current user, whom the server may go on as elsewhere.</summary>
    [SkippableFact]
    public async Task The_current_user_can_be_delegated()
    {
        Skip.If(!OperatingSystem.IsWindows(), "Windows only");
        var asked = await AskedAsync(CurrentUser with { Package = SspiPackage.Kerberos });
        Assert.True(asked.UseCurrentUser);
        Assert.True(asked.Delegate);
        Assert.Null(asked.Credential);
        Assert.Equal(SecurityPackage.Kerberos, asked.Package);
        Assert.False(asked.Sign || asked.Encrypt);
    }

    [Fact]
    public async Task A_KDC_proxy_can_have_an_authority_of_its_own()
    {
        var credentials = new SspiCredentials
        {
            UserName = "alice",
            Password = "Secr3t",
            KdcUrl = "https://gateway.example.com/KdcProxy",
        };
        Assert.Null((await AskedAsync(credentials)).KdcCertificateAuthorities);

        var path = Path.GetTempFileName();
        try
        {
            byte[]? trusted = null;
            await File.WriteAllBytesAsync(path, TestTdsClient.Certificate.RawData);
            var asked = await AskedAsync(
                credentials with { KdcProxyCertificate = path },
                options => trusted = Assert.Single(options.KdcCertificateAuthorities!).RawData);
            Assert.Equal(TestTdsClient.Certificate.RawData, trusted);
            Assert.False(asked.Delegate);
        }
        finally
        {
            File.Delete(path);
        }

        await using var server = Start();
        await Assert.ThrowsAsync<NotSupportedException>(
            () => ConnectAsync(server, credentials with { KdcProxyExcludeSystemRoots = true }));
    }

    /// <summary>The account that comes with a connection wins, over the current user too.</summary>
    [Fact]
    public async Task The_account_of_a_connection_replaces_the_current_user()
    {
        await using var server = Start();
        var account = new NetworkCredential("alice", "Secr3t", "EXAMPLE");
        ClientSecurityOptions? asked = null;
        var options = new ClientOptions
        {
            CertificateValidation = (_, _, _, _) => true,
            StreamConnector = new AccountConnector(account, new Uri("https://gateway.example.com/KdcProxy")),
            SecurityContextFactory = new Factory(security =>
            {
                asked = security;
                throw new SecurityContextException(SecurityError.LogonDenied, "no");
            }),
        };
        await Assert.ThrowsAsync<SqlException>(() => ConnectAsync(server, CurrentUser, options));
        Assert.Equal(("alice", "Secr3t", "EXAMPLE"), (asked!.Credential!.UserName, asked.Credential.Password, asked.Credential.Domain));
        Assert.Equal(new Uri("https://gateway.example.com/KdcProxy"), asked.KdcUrl);
        Assert.False(asked.UseCurrentUser);

        // They are for the portable library: Windows would find the KDC itself.
        var system = new SspiCredentials { UserName = "bob", Password = "other", Backend = SecurityBackend.System };
        await Assert.ThrowsAsync<SqlException>(() => ConnectAsync(server, system, options));
        Assert.Equal(("alice", SecurityBackend.Portable, false), (asked.Credential.UserName, asked.Backend, asked.Delegate));
        await Assert.ThrowsAsync<SqlException>(
            () => ConnectAsync(server, CurrentUser with { Backend = SecurityBackend.System }, options));
        Assert.Equal(("alice", SecurityBackend.Portable), (asked.Credential.UserName, asked.Backend));
    }

    /// <summary>The library of the connection string is asked, with all that it needs and nothing that it cannot do.</summary>
    [Fact]
    public async Task An_account_can_use_the_library_of_the_system()
    {
        var credentials = new SspiCredentials
        {
            UserName = @"EXAMPLE\alice",
            Password = "Secr3t",
            Package = SspiPackage.Ntlm,
            Backend = SecurityBackend.System,
            ChannelBinding = true,
        };
        var asked = await AskedAsync(credentials);
        Assert.Equal((SecurityBackend.System, SecurityPackage.Ntlm), (asked.Backend, asked.Package));
        Assert.Equal((@"EXAMPLE\alice", "Secr3t"), (asked.Credential!.UserName, asked.Credential.Password));
        Assert.True(asked.Delegate);
        Assert.False(asked.UseCurrentUser || asked.Sign || asked.Encrypt);
        Assert.NotNull(asked.ChannelBinding);

        await using var server = Start();
        await Assert.ThrowsAsync<NotSupportedException>(
            () => ConnectAsync(server, credentials with { KdcUrl = "tcp://dc.example.com" }));
        if (!OperatingSystem.IsWindows())
        {
            await Assert.ThrowsAsync<PlatformNotSupportedException>(() => ConnectAsync(server, credentials));
        }
    }

    /// <summary>A connection that one library logged in is not for those who ask for another.</summary>
    [Fact]
    public async Task Pools_are_of_one_library()
    {
        await using var server = TestServer.Start(new DelegateHandler((session, _) => [Reply.Scalar("id", (int)session.Id)])
        {
            OnLogin = _ => new LoginDecision.Accept(),
        });
        var asked = new ConcurrentQueue<SecurityBackend>();
        var options = new ClientOptions
        {
            StreamConnector = MemoryNetwork.Instance,
            SecurityContextFactory = new Factory(security =>
            {
                asked.Enqueue(security.Backend);
                return DispatchProxy.Create<ISecurityContext, Accepted>();
            }),
        };
        var system = await Id("system");
        var portable = await Id("sspi-rs");
        Assert.NotEqual(system, portable);
        Assert.Equal(system, await Id("system"));
        Assert.Equal(portable, await Id("sspi-rs"));
        Assert.Equal([SecurityBackend.System, SecurityBackend.Portable], asked);

        async Task<object?> Id(string library)
        {
            await using var connection = new SqlConnection(
                $"Server={server.DataSource};Authentication=Ntlm;User ID=alice;Password=Secr3t;Encrypt=Optional;SSPI Library={library}")
            {
                Options = options,
            };
            await connection.OpenAsync();
            using var command = new SqlCommand("ID", connection);
            return await command.ExecuteScalarAsync();
        }
    }

    /// <summary>An application that impersonates its users: a connection of one is not for another.</summary>
    [SkippableFact]
    public void Pools_are_of_one_user()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows impersonates");
        }

        var current = new SqlCredentials.Integrated(CurrentUser);
        var given = new SqlCredentials.Integrated(new SspiCredentials { UserName = "alice" });
        var before = IronSql.CurrentUser.Find(current);
        Assert.NotNull(before);
        Assert.Equal(before, IronSql.CurrentUser.Find(current));
        Assert.Null(IronSql.CurrentUser.Find(given));

        var (during, other) = AsAnonymous(
            () => (IronSql.CurrentUser.Find(current), IronSql.CurrentUser.Find(given)));
        Assert.StartsWith("S-1-5-7", during, StringComparison.Ordinal);
        Assert.Null(other);
        Assert.Equal(before, IronSql.CurrentUser.Find(current));
    }

    /// <summary>
    /// A connection is that of the user who opened it, whatever thread logs in, and also when it is made again later. The
    /// application impersonates with Windows' own functions, which .NET does not carry from one thread to another.
    /// </summary>
    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Logs_in_and_reconnects_as_the_user_who_opened(bool async)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows impersonates");
        }

        await using var server = TestServer.Start(new DelegateHandler((session, _) => [Reply.Scalar("id", (int)session.Id)])
        {
            OnLogin = _ => new LoginDecision.Accept(),
        });
        var users = new ConcurrentQueue<string>();
        var options = new ClientOptions
        {
            StreamConnector = MemoryNetwork.Instance,
            SecurityContextFactory = new Factory(_ =>
            {
                users.Enqueue(OperatingSystem.IsWindows() ? CurrentSid() : "");
                return DispatchProxy.Create<ISecurityContext, Accepted>();
            }),
        };
        await using var connection = new SqlConnection(
            $"Server={server.DataSource};Integrated Security=True;Encrypt=Optional;Connect Retry Count=1")
        {
            Options = options,
        };
        using var command = new SqlCommand("ID", connection);

        // First as whoever runs the tests.
        await Open();
        var own = command.ExecuteScalar();
        await connection.CloseAsync();
        var self = Assert.Single(users);

        await AsAnonymous(() => Open());
        Assert.Equal([self, "S-1-5-7"], users);
        await server.DropConnectionsAsync();
        await ProxyFixture.UntilClosedAsync(connection.CurrentClient!);
        var id = async ? await command.ExecuteScalarAsync() : command.ExecuteScalar();
        Assert.NotEqual(own, id);
        Assert.Equal([self, "S-1-5-7", "S-1-5-7"], users);
        Assert.Equal(1, connection.CurrentClient!.Reconnections);
        await connection.CloseAsync();

        // The pool keeps it for that user.
        await Open();
        Assert.NotEqual(id, command.ExecuteScalar());
        await connection.CloseAsync();
        Assert.Equal([self, "S-1-5-7", "S-1-5-7", self], users);
        await AsAnonymous(() => Open());
        Assert.Equal(id, command.ExecuteScalar());
        Assert.Equal(4, users.Count);

        Task Open()
        {
            if (async)
            {
                return connection.OpenAsync();
            }

            connection.Open();
            return Task.CompletedTask;
        }
    }

    /// <summary><c>runas /netonly</c> keeps the user's name, but logs in to servers as another.</summary>
    [SkippableFact]
    public void Tells_apart_the_accounts_for_the_network()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has a current user");
        }

        // Windows does not check such an account until it is used.
        using var process = WindowsIdentity.GetCurrent();
        var names = new HashSet<string> { IronSql.CurrentUser.Name(process) };
        foreach (var account in Logons.Accounts)
        {
            using var token = WindowsUser.LogOn(account);
            using var identity = new WindowsIdentity(token.DangerousGetHandle());
            Assert.Equal(process.User, identity.User);
            Assert.True(names.Add(IronSql.CurrentUser.Name(identity)), account.UserName);
            Assert.False(names.Add(IronSql.CurrentUser.Name(identity)), account.UserName);
        }
    }

    /// <summary>
    /// Against the server of <see cref="LiveTests"/>, as a user that has the lab's account for the network, over ADO.NET.
    /// </summary>
    [SkippableTheory]
    [InlineData("")]
    [InlineData("Authentication=Kerberos")]
    [InlineData("Authentication=Ntlm")]
    [InlineData("Encrypt=Optional")]
    public void Logs_in_as_the_current_user(string settings)
    {
        LiveTests.Lab();
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has a current user");
        }

        var account = Logons.Lab();
        Skip.If(account is null, "RDP_USERNAME has no domain");
        using var token = WindowsUser.LogOn(account);
        var name = AskNameAs(token, settings);
        Assert.True(name.EndsWith($@"\{account.UserName}", StringComparison.OrdinalIgnoreCase), "another user logged in");
    }

    [SupportedOSPlatform("windows")]
    private static string AskNameAs(SafeAccessTokenHandle token, string settings) =>
        WindowsIdentity.RunImpersonated(token, () => AskName(settings));

    [SupportedOSPlatform("windows")]
    private static string AskName(string settings)
    {
        using var identity = WindowsIdentity.GetCurrent();
        Skip.If(
            identity.ImpersonationLevel < TokenImpersonationLevel.Impersonation,
            "Windows does not let this process act as another logon session");
        using var connection = new SqlConnection(
            $"Server={Environment.GetEnvironmentVariable("IRONSQL_LAB_SERVER")};Integrated Security=True;"
            + $"TrustServerCertificate=True;Pooling=False;{settings}");
        connection.Open();
        using var command = new SqlCommand("SELECT SUSER_SNAME()", connection);
        return (string)command.ExecuteScalar()!;
    }

    private static TestServer Start() => TestServer.Start(
        ClientTests.Lengths(), new SqlServerOptions { Certificate = TestTdsClient.Certificate });

    /// <summary>What a login asks the security library for.</summary>
    private static async Task<ClientSecurityOptions> AskedAsync(
        SspiCredentials credentials, Action<ClientSecurityOptions>? check = null)
    {
        await using var server = Start();
        ClientSecurityOptions? asked = null;
        var options = new ClientOptions
        {
            CertificateValidation = (_, _, _, _) => true,
            SecurityContextFactory = new Factory(security =>
            {
                asked = security;
                check?.Invoke(security);
                throw new SecurityContextException(SecurityError.LogonDenied, "no");
            }),
        };
        await Assert.ThrowsAsync<SqlException>(() => ConnectAsync(server, credentials, options));
        return asked!;
    }

    private static async Task ConnectAsync(
        TestServer server,
        SspiCredentials credentials,
        ClientOptions? options = null,
        bool async = true)
    {
        var config = SqlConfig.FromConnectionString($"Server={server.DataSource};TrustServerCertificate=True") with
        {
            Credentials = new SqlCredentials.Integrated(credentials),
        };
        options ??= new();
        await using var memory = new MemoryListener(server.ServeAsync);
        options = options with
        {
            StreamConnector = options.StreamConnector is AccountConnector account ? account with { Next = memory } : memory,
        };
        await using var client = await Client.Connect(async, config, options, CancellationToken.None);
    }

    [SupportedOSPlatform("windows")]
    private static string CurrentSid()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User!.Value;
    }

    [SupportedOSPlatform("windows")]
    private static T AsAnonymous<T>(Func<T> action)
    {
        if (!ImpersonateAnonymousToken(GetCurrentThread()))
        {
            throw new Win32Exception();
        }

        try
        {
            return action();
        }
        finally
        {
            if (!RevertToSelf())
            {
                Environment.FailFast("the thread stays anonymous");
            }
        }
    }

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ImpersonateAnonymousToken(nint thread);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RevertToSelf();

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetCurrentThread();

    /// <summary>The accounts that the tests log on with. Apart from the tests, whose static constructor does more.</summary>
    internal static class Logons
    {
        /// <summary>For <see cref="Tells_apart_the_accounts_for_the_network"/>.</summary>
        public static readonly NetworkCredential[] Accounts = [new("alice", "x", "EXAMPLE"), new("bob", "x", "EXAMPLE")];

        /// <summary>Before any test makes a key: see <see cref="WindowsUser.LogOn"/>.</summary>
        [ModuleInitializer]
        internal static void Prepare()
        {
            if (!OperatingSystem.IsWindows())
            {
                return;
            }

            WindowsUser.Prepare([.. Accounts.Select(account => (account, 0))]);
            if (Environment.GetEnvironmentVariable("IRONSQL_LAB_SERVER") is { Length: > 0 } && Lab() is { } lab)
            {
                WindowsUser.Prepare((lab, 0));
            }
        }

        /// <summary>The lab's account; null without one, or without its domain.</summary>
        public static NetworkCredential? Lab() =>
            Environment.GetEnvironmentVariable("RDP_USERNAME")?.Split('\\', 2) is [var domain, var user]
            && Environment.GetEnvironmentVariable("RDP_PASSWORD") is { } password
                ? new NetworkCredential(user, password, domain)
                : null;
    }

    internal sealed class Factory(Func<ClientSecurityOptions, ISecurityContext> create) : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) => create(options);

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    /// <summary>A provider that tells its next token, or null when it does not know the server.</summary>
    private sealed class Provider(Func<byte[], SspiAuthenticationParameters, byte[]?> next) : SspiContextProvider
    {
        protected override bool GenerateContext(
            ReadOnlySpan<byte> incomingBlob, IBufferWriter<byte> outgoingBlobWriter, SspiAuthenticationParameters authParams)
        {
            var token = next(incomingBlob.ToArray(), authParams);
            outgoingBlobWriter.Write(token);
            return token is not null;
        }
    }

    /// <summary>A security context that has one token to send.</summary>
    internal class Accepted : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod!.Name == nameof(ISecurityContext.StepAsync)
                ? new ValueTask<SecurityStep>(new SecurityStep(new byte[] { 1 }, true))
                : null;
    }

    /// <summary>A security context whose first step does not find the server.</summary>
    internal class UnknownTarget : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod!.Name == nameof(ISecurityContext.StepAsync)
                ? throw new SecurityContextException(SecurityError.UnknownTarget, "who is it?")
                : null;
    }

    private sealed record AccountConnector(NetworkCredential Account, Uri Kdc) : IStreamConnector
    {
        public IStreamConnector? Next { get; init; }

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            var direct = await Next!.ConnectAsync(host, port, cancellationToken);
            return new ConnectedStream(direct.Stream) { Credential = Account, KdcUrl = Kdc };
        }
    }
}
