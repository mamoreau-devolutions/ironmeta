using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// An application that impersonates a Windows user while it connects with a password, or with TLS. Windows refuses much to a user
/// whom the thread may only identify, and to the anonymous one: none of it is needed from them.
/// </summary>
[Collection(NativeHttpTests.Name)]
public sealed class ImpersonationTests
{
    private const string Password = "Correct horse 9 battery";
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(60);
    private static readonly AsyncLocal<string?> s_local = new();

    /// <summary>Who impersonates, and whether other threads do too.</summary>
    public static TheoryData<WindowsUserKind, bool> Users => new()
    {
        { WindowsUserKind.Identified, false },
        { WindowsUserKind.Anonymous, false },
        { WindowsUserKind.LoggedOn, false },
        { WindowsUserKind.Identified, true },
        { WindowsUserKind.LoggedOn, true },
    };

    public static TheoryData<WindowsUserKind, bool, SecurityPackage> Logins
    {
        get
        {
            var logins = new TheoryData<WindowsUserKind, bool, SecurityPackage>();
            foreach (var user in Users)
            {
                foreach (var package in Enum.GetValues<SecurityPackage>())
                {
                    logins.Add((WindowsUserKind)user[0], (bool)user[1], package);
                }
            }

            return logins;
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task RunsAsTheProcessWhereverItGoesOn(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var process = WindowsUser.Current;
        Assert.Equal(TokenImpersonationLevel.None, process.Level);
        await WindowsUser.RunAsync(kind, flows, () => ProcessUser.RunAsync(async () =>
        {
            AssertProcess();
            await Task.Yield();
            AssertProcess();
            await Task.Delay(20).ConfigureAwait(false);
            AssertProcess();
            await Task.Run(AssertProcess);
            await Task.Factory.StartNew(
                AssertProcess, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

            // Also within one that somebody else started.
            await ProcessUser.RunAsync(async () =>
            {
                AssertProcess();
                await Task.Yield();
                AssertProcess();
            });
            return 0;
        }));
        AssertProcess();

        void AssertProcess()
        {
            if (OperatingSystem.IsWindows())
            {
                Assert.Equal(process, WindowsUser.Current);
            }
        }
    }

    /// <summary><see cref="WindowsUser.RunAsync"/> checks that the user is back.</summary>
    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task GivesTheUserBackAfterAnError(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        await LoadAsync();
        using var cancelling = new CancellationTokenSource();
        await RunAsync(() => throw new InvalidDataException("at once"), typeof(InvalidDataException));
        await RunAsync(
            async () =>
            {
                await Task.Delay(20);
                throw new InvalidDataException("later");
            },
            typeof(InvalidDataException));
        cancelling.CancelAfter(20);
        await RunAsync(() => Task.Delay(Timeout.Infinite, cancelling.Token), typeof(TaskCanceledException));

        Task<int> RunAsync(Func<Task> work, Type error) => OperatingSystem.IsWindows()
            ? WindowsUser.RunAsync(kind, flows, async () =>
            {
                Assert.IsType(error, await Record.ExceptionAsync(() => ProcessUser.RunAsync(work)));
                return 0;
            })
            : throw WindowsOnly();
    }

    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task RunsCallbacksAsTheCaller(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var process = WindowsUser.Current;
        await WindowsUser.RunAsync(kind, flows, async () =>
        {
            s_local.Value = "the caller's";
            var caller = Current();
            await ProcessUser.RunAsync(async () =>
            {
                s_local.Value = "the work's";
                Assert.Equal((caller, "the caller's"), ProcessUser.RunAsCaller(() => (Current(), s_local.Value)));
                Assert.Equal((process, "the work's"), (Current(), s_local.Value));
                await ProcessUser.RunAsync(() =>
                {
                    Assert.Equal(caller, ProcessUser.RunAsCaller(Current));
                    return Task.CompletedTask;
                });
                Assert.Throws<InvalidDataException>(() => ProcessUser.RunAsCaller<int>(() => throw new InvalidDataException()));
                Assert.Equal(process, Current());

                // A callback that comes to the same again.
                Assert.Equal(caller, ProcessUser.RunAsCaller(() =>
                {
                    ProcessUser.RunAsync(() =>
                    {
                        Assert.Equal(process, Current());
                        Assert.Equal(caller, ProcessUser.RunAsCaller(Current));
                        return Task.CompletedTask;
                    }).GetAwaiter().GetResult();
                    return Current();
                }));
                Assert.Equal(process, Current());

                // A user that is only the caller's thread's is not that of others, as if nothing were run as the process.
                await Task.Delay(20).ConfigureAwait(false);
                Assert.Equal(flows ? caller : process, ProcessUser.RunAsCaller(Current));
                Assert.Equal(process, Current());
            });
            return 0;
        });

        static (string? User, TokenImpersonationLevel Level) Current() =>
            OperatingSystem.IsWindows() ? WindowsUser.Current : throw WindowsOnly();
    }

    /// <summary>A user of the caller's thread alone stays so: what the caller starts afterwards does not get them.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.Anonymous)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task DoesNotPassOnTheUserOfAThread(WindowsUserKind kind)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var captured = CapturedUser.Capture();
        var found = await WindowsUser.RunAsync(kind, false, () =>
        {
            Assert.True(ProcessUser.RunAsync(() => Task.CompletedTask).IsCompletedSuccessfully);
            if (OperatingSystem.IsWindows())
            {
                captured.CreateClient(SspiSecurityContextFactory.Instance, new ClientSecurityOptions
                {
                    Package = SecurityPackage.Ntlm,
                    Credential = null,
                    UseCurrentUser = true,
                    TargetName = "host/192.0.2.1",
                }).Dispose();
            }

            return Task.Run(() => OperatingSystem.IsWindows() ? WindowsUser.Current.Level : default);
        });
        Assert.Equal(TokenImpersonationLevel.None, found);
    }

    /// <summary>What a caller sets to keep its values from what it starts stays as it was.</summary>
    [Fact]
    public async Task RunsWithoutTheFlowOfTheContext()
    {
        Task<int> running;
        using (ExecutionContext.SuppressFlow())
        {
            running = ProcessUser.RunAsync(async () =>
            {
                await Task.Yield();
                return ProcessUser.RunAsCaller(() => 7);
            });
            Assert.True(ExecutionContext.IsFlowSuppressed());
        }

        Assert.Equal(7, await running);
        Assert.Equal(8, ProcessUser.RunAsCaller(() => 8));
        using (ProcessUser.Enter())
        {
            Assert.False(ExecutionContext.IsFlowSuppressed());
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Logins))]
    public async Task LogsInWithAPassword(WindowsUserKind kind, bool flows, SecurityPackage package)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        // First as the process, to load what the thread needs: the user may not be able to open a file.
        await using var kdc = new TestKdc();
        await LogInAsync(static step => step());
        await LogInAsync(step => OperatingSystem.IsWindows() ? WindowsUser.RunAsync(kind, flows, step) : throw WindowsOnly());

        async Task LogInAsync(Func<Func<Task<SecurityStep>>, Task<SecurityStep>> run)
        {
            ISecurityContext? client = null;
            ISecurityContext? server = null;
            await run(() =>
            {
                client = CreateClient();
                server = CreateServer();
                return Task.FromResult(default(SecurityStep));
            });
            using (client)
            using (server)
            {
                byte[] token = [];
                for (var isClient = true; !(client!.IsComplete && server!.IsComplete); isClient = !isClient)
                {
                    var context = isClient ? client : server!;
                    var input = token;
                    token = (await run(() => context.StepAsync(input).AsTask()).WaitAsync(s_patience)).Token.ToArray();
                }

                Assert.Equal(package == SecurityPackage.Ntlm ? "NTLM" : "Kerberos", client.PackageName);
                Assert.Equal(package == SecurityPackage.Ntlm ? @"EXAMPLE\alice" : "alice@EXAMPLE.COM", server.ClientName);
                server.VerifySignature("signed"u8, client.Sign("signed"u8));
            }
        }

        ISecurityContext CreateClient() => SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = package == SecurityPackage.Ntlm
                ? new NetworkCredential("alice", Password, "EXAMPLE") : TestKdc.Client,
            TargetName = kdc.Service.ServicePrincipalName,
            KdcUrl = package == SecurityPackage.Ntlm ? null : kdc.MemoryUrl,
        });

        ISecurityContext CreateServer() => SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = package == SecurityPackage.Ntlm ? [new NetworkCredential("alice", Password, "EXAMPLE")] : [],
            KerberosKey = package == SecurityPackage.Ntlm ? null : kdc.Service,
        });
    }

    /// <summary>As the protocols' clients and servers do, with the callback of an application.</summary>
    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task ConnectsWithTls(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var certificate = CreateCertificate();
        (string? User, TokenImpersonationLevel Level) asked = default;
        await ConnectAsync();
        var process = asked;
        (string? User, TokenImpersonationLevel Level) caller = default;
        await WindowsUser.RunAsync(kind, flows, () =>
        {
            caller = OperatingSystem.IsWindows() ? WindowsUser.Current : default;
            return ConnectAsync();
        });
        Assert.Equal(flows ? caller : process, asked);

        async Task<int> ConnectAsync()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            using var client = new TcpClient();
            var accepting = listener.AcceptTcpClientAsync();
            await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            using var server = await accepting;
            await using var clientTls = new SslStream(client.GetStream());
            await using var serverTls = new SslStream(server.GetStream());
            var serving = ProcessUser.RunAsync(() => serverTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                // Offline: it would look for the issuer on the network.
                ServerCertificateContext = SslStreamCertificateContext.Create(certificate, null, offline: true),
            }));
            await ProcessUser.RunAsync(() => clientTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "server.example.com",
                RemoteCertificateValidationCallback = (_, _, chain, errors) => ProcessUser.RunAsCaller(() =>
                {
                    asked = OperatingSystem.IsWindows() ? WindowsUser.Current : default;
                    return chain is not null && errors == SslPolicyErrors.RemoteCertificateChainErrors;
                }),
            })).WaitAsync(s_patience);
            await serving.WaitAsync(s_patience);
            await clientTls.WriteAsync(new byte[] { 5 });
            Assert.Equal(5, serverTls.ReadByte());
            return 0;
        }
    }

    /// <summary>Windows needs more than to know who they are: it is an error, and never somebody else.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    public async Task ACurrentUserWhoIsOnlyIdentifiedCannotLogIn(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        await LoadAsync();
        foreach (var package in Enum.GetValues<SecurityPackage>())
        {
            using var warm = Create(package);
            var error = await WindowsUser.RunAsync(kind, flows, async () => await Record.ExceptionAsync(async () =>
            {
                using var client = Create(package);
                await client.StepAsync(default);
            }));
            var refused = Assert.IsType<SecurityContextException>(error);
            Assert.Equal(SecurityError.LogonDenied, refused.Error);
            Assert.Contains("impersonat", refused.Message, StringComparison.Ordinal);
        }

        static ISecurityContext Create(SecurityPackage package) => SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = null,
            UseCurrentUser = true,
            TargetName = "host/192.0.2.1",
        });
    }

    /// <summary>Loads what the tests need as a user who may not be able to open a file.</summary>
    private static async Task LoadAsync() => Assert.IsType<InvalidDataException>(
        await Record.ExceptionAsync(() => Task.FromException(new InvalidDataException())));

    private static SkipException WindowsOnly() => new("only Windows has users to impersonate");

    private static X509Certificate2 CreateCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=server.example.com", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("server.example.com");
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        // Windows only serves TLS with a key from a file.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
    }
}
