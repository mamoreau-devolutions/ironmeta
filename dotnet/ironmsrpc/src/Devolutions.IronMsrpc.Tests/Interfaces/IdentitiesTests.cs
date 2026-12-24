using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.Identities;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using Lsa = Devolutions.IronMsrpc.Interfaces.SecurityPolicy.LocalSecurityAuthority;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-identities</c>: the services, the tasks and the names of a computer in memory.
/// </summary>
public class IdentitiesTests
{
    private const uint LogonFailure = 0x8007_052E;

    private static readonly RpcSid Domain = new(5, 21, 7, 8, 9);
    private static readonly RpcSid Computer = new(5, 21, 1, 2, 3);
    private static readonly RpcSid Backup = new(5, 21, 7, 8, 9, 1104);
    private static readonly RpcSid LocalBackup = new(5, 21, 1, 2, 3, 1001);

    [Fact]
    public async Task UsesOfAnAccount()
    {
        await using var machine = await Machine.StartAsync();
        var account = (await Account.FindAsync(machine.Policy, @"Example\Backup"))!;
        Assert.Equal(@"EXAMPLE\backup", account.LogonName);
        var found = await AccountUse.FindAsync(machine.Sources, account, machine.Policy);
        Assert.Equal(["Backup", "Copy", @"\Nightly", @"\Vendor\Sync"], found.Identities.Select(i => i.Place));
        Assert.Equal([true, true, true, false], found.Identities.Select(i => i.HasPassword));
        Assert.Equal(["Secret", @"\Broken"], found.Failures.Select(f => f.Place));

        // By its SID it is the same, and without the names of the machine the unusual one is missing.
        var same = (await Account.FindAsync(machine.Policy, Backup.ToString()))!;
        Assert.Equal(account.LogonName, same.LogonName);
        found = await AccountUse.FindAsync(machine.Sources, same);
        Assert.Equal(["Backup", @"\Nightly", @"\Vendor\Sync"], found.Identities.Select(i => i.Place));

        // The account of the computer with the same name.
        var local = (await Account.FindAsync(machine.Policy, @".\backup"))!;
        Assert.Equal(@"PC1\backup", local.LogonName);
        found = await AccountUse.FindAsync(machine.Sources, local, machine.Policy);
        Assert.Equal(["Local", @"\Bare"], found.Identities.Select(i => i.Place));
        Assert.Null(await Account.FindAsync(machine.Policy, @"EXAMPLE\nobody"));
        Assert.Null(await Account.FindAsync(machine.Policy, "S-1-x"));
    }

    [Fact]
    public async Task ANewPassword()
    {
        await using var machine = await Machine.StartAsync();
        var account = (await Account.FindAsync(machine.Policy, "backup@example.com"))!;
        var uses = (await AccountUse.FindAsync(machine.Sources, account, machine.Policy)).Identities;

        var report = await AccountUse.SetPasswordAsync(machine.Sources, uses, account, "New1", isDryRun: true);
        Assert.Equal(
            [
                PasswordOutcome.WouldChange, PasswordOutcome.WouldChange, PasswordOutcome.WouldChange,
                PasswordOutcome.NoPassword,
            ],
            report.Results.Select(r => r.Outcome));
        Assert.Empty(machine.Passwords);

        // One of them got another account meanwhile.
        machine.Services["Copy"] = "LocalSystem";
        report = await AccountUse.SetPasswordAsync(machine.Sources, uses, account, "New1", isDryRun: false);
        Assert.Equal(
            [
                PasswordOutcome.Changed, PasswordOutcome.Failed, PasswordOutcome.Changed, PasswordOutcome.NoPassword,
            ],
            report.Results.Select(r => r.Outcome));
        Assert.IsType<InvalidOperationException>(report.Results[1].Error);
        string[] expected = [@"Backup example\BACKUP New1", @"\Nightly EXAMPLE\backup New1"];
        Assert.Equal(expected, machine.Passwords);

        report = await AccountUse.SetPasswordAsync(machine.Sources, [uses[2]], account, "wrong", isDryRun: false);
        Assert.Equal(LogonFailure, Assert.IsType<RpcException>(report.Results[0].Error).Status);

        // Without encryption, nothing is sent.
        await using var open = await Machine.StartAsync(AuthLevel.PacketIntegrity);
        report = await AccountUse.SetPasswordAsync(open.Sources, uses, account, "New2", isDryRun: false);
        Assert.DoesNotContain(report.Results, r => r.Outcome == PasswordOutcome.Changed);
        Assert.Empty(open.Passwords);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OtherSources(bool canSave)
    {
        var account = new Account("EXAMPLE", "backup", dnsDomain: "example.com");
        var pools = new Pools(canSave);
        IIdentitySource[] sources = [new Gone(), pools];
        var found = await AccountUse.FindAsync(sources, account);
        Assert.Equal("Default", Assert.Single(found.Identities).Place);
        Assert.Equal("gone", Assert.Single(found.Failures).Kind);

        await AccountUse.SetPasswordAsync(sources, found.Identities, account, "New1", isDryRun: true);
        Assert.Empty(pools.Log);
        var report = await AccountUse.SetPasswordAsync(sources, found.Identities, account, "New1", isDryRun: false);
        Assert.Equal(["Default New1", "saved"], pools.Log);
        Assert.Equal(
            canSave ? PasswordOutcome.Changed : PasswordOutcome.NotSaved, Assert.Single(report.Results).Outcome);
        Assert.Equal(canSave ? 0 : 1, report.Failures.Count);

        report = await AccountUse.SetPasswordAsync([], found.Identities, account, "New1", isDryRun: true);
        Assert.Equal(PasswordOutcome.Failed, Assert.Single(report.Results).Outcome);
    }

    [Fact]
    public async Task Canceled()
    {
        var account = new Account("EXAMPLE", "backup");
        using var canceled = new CancellationTokenSource();
        await canceled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => AccountUse.FindAsync([new Pools(true)], account, cancellationToken: canceled.Token));
    }

    /// <summary>A source of someone else, which keeps changes back and may not save them.</summary>
    private sealed class Pools(bool canSave) : IIdentitySource
    {
        public List<string> Log { get; } = [];

        public string Kind => "pool";

        public Task<IdentityList> GetIdentitiesAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(new IdentityList(
                [new Identity(Kind, "Default", "Default", "backup@EXAMPLE.com", true)], []));
        }

        public Task SetPasswordAsync(
            Identity identity, Account account, string password, CancellationToken cancellationToken)
        {
            Log.Add($"{identity.Place} {password}");
            return Task.CompletedTask;
        }

        public Task SaveAsync(CancellationToken cancellationToken)
        {
            Log.Add("saved");
            return canSave ? Task.CompletedTask : Task.FromException(new WireFormatException("no"));
        }
    }

    /// <summary>A source whose connection is gone.</summary>
    private sealed class Gone : IIdentitySource
    {
        public string Kind => "gone";

        public Task<IdentityList> GetIdentitiesAsync(CancellationToken cancellationToken) =>
            Task.FromException<IdentityList>(new RpcException(RpcError.ConnectionClosed, "gone"));

        public Task SetPasswordAsync(
            Identity identity, Account account, string password, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("it has nothing");
    }

    private sealed class Machine : IAsyncDisposable
    {
        private readonly Dictionary<string, string> _tasks = new()
        {
            [@"\Nightly"] = Definition(Backup.ToString(), "Password"),
            [@"\Bare"] = Definition("backup", "Password"),
            [@"\Users"] = Definition("S-1-5-32-545", "Group").Replace("UserId>", "GroupId>", StringComparison.Ordinal),
            [@"\Broken"] = "<Task>",
            [@"\Vendor\Sync"] = Definition(@"example.com\backup", "S4U"),
        };

        private readonly List<RpcClient> _connections = [];

        /// <summary>The account of each service.</summary>
        public Dictionary<string, string> Services { get; } = new()
        {
            ["Spooler"] = "LocalSystem",
            ["Backup"] = @"example\BACKUP",
            ["Copy"] = "night.jobs@example.com",
            ["Local"] = @".\backup",
            ["Secret"] = @"EXAMPLE\backup",
        };

        /// <summary>What got a password, with its account.</summary>
        public List<string> Passwords { get; } = [];

        public IIdentitySource[] Sources { get; private set; } = [];

        public LsaClient Policy { get; private set; } = null!;

        public static async Task<Machine> StartAsync(AuthLevel level = AuthLevel.PacketPrivacy)
        {
            var machine = new Machine();
            Sources(await ConnectAsync(machine.Scm()), await ConnectAsync(machine.Scheduler()));
            machine.Policy = new LsaClient(await ConnectAsync(Names()));
            return machine;

            void Sources(RpcClient scm, RpcClient scheduler) => machine.Sources =
            [
                new ServiceIdentities(new ServiceControlClient(scm)),
                new TaskIdentities(new TaskSchedulerClient(scheduler)),
            ];

            async Task<RpcClient> ConnectAsync(RpcService service)
            {
                var options = new RpcServerOptions
                {
                    Accounts = [EchoService.Alice],
                    SecurityContextFactory = SspiSecurityContextFactory.Instance,
                };
                var config = new BindConfig(service.Interface) { AuthLevel = level };
                var rpc = await TestServer.ConnectAsync(
                    new RpcServer([service], options), TestServer.Authenticated(config));
                machine._connections.Add(rpc);
                return rpc;
            }
        }

        public async ValueTask DisposeAsync()
        {
            foreach (var connection in _connections)
            {
                await connection.DisposeAsync();
            }
        }

        private static string Definition(string account, string logonType) =>
            $"""
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="A"><UserId>{account}</UserId><LogonType>{logonType}</LogonType></Principal></Principals></Task>
            """;

        /// <summary>The number of a service, or a high one for the manager.</summary>
        private static ContextHandle Handle(int number) => new(0, new Guid(number, 1, 1, new byte[8]));

        private RpcService Scm() => new RpcService(ServiceControl.Interface)
            .Serve(ServiceControl.OpenManager, (_, _) => (Handle(1000), 0u))
            .Serve(ServiceControl.CloseServiceHandle, (_, _) => (default, 0u))
            .Serve(ServiceControl.OpenService, (_, r) => r.ServiceName == "Secret"
                ? (default, ServiceError.AccessDenied)
                : (Handle(Services.Keys.ToList().IndexOf(r.ServiceName)), 0u))
            .Serve(ServiceControl.EnumServicesStatus, (_, _) =>
            {
                var (table, strings) = (new List<byte>(), new List<byte>());
                var number = new byte[4];
                foreach (var name in Services.Keys)
                {
                    var at = (uint)((Services.Count * 36) + strings.Count);
                    foreach (var value in (uint[])[at, at, 0x10, 1, 0, 0, 0, 0, 0])
                    {
                        BinaryPrimitives.WriteUInt32LittleEndian(number, value);
                        table.AddRange(number);
                    }

                    strings.AddRange(Encoding.Unicode.GetBytes(name + "\0"));
                }

                return ([.. table, .. strings], 0u, (uint)Services.Count, 0u, 0u);
            })
            .Serve(ServiceControl.QueryServiceConfig, (_, r) =>
                (new ServiceConfiguration { AccountName = Find(r.Item1).Value }, 0u, 0u))
            .Serve(ServiceControl.ChangeServiceConfig, (_, r) =>
            {
                var service = Find(r.Service);
                Assert.Equal(service.Value, r.AccountName);
                Assert.Equal((null, null), (r.BinaryPath, r.DisplayName));
                Passwords.Add($"{service.Key} {r.AccountName} {Encoding.Unicode.GetString(r.Password!).TrimEnd('\0')}");
                return ((uint?)null, 0u);
            });

        private KeyValuePair<string, string> Find(ContextHandle handle) =>
            Services.Where((_, i) => Handle(i).Uuid == handle.Uuid).Single();

        private RpcService Scheduler() => new RpcService(TaskSchedulerService.Interface)
            .Serve(TaskSchedulerService.EnumFolders, (_, r) => Page(r.Item1 == @"\" ? ["Vendor"] : []))
            .Serve(TaskSchedulerService.EnumTasks, (_, r) =>
                Page(r.Path == @"\" ? ["Nightly", "Bare", "Users", "Broken"] : ["Sync"]))
            .Serve(TaskSchedulerService.RetrieveTask, (_, r) => ((string?)_tasks[r.Path], 0u))
            .Serve(TaskSchedulerService.RegisterTask, (_, r) =>
            {
                Assert.Equal(_tasks[r.Path!], r.Xml);

                // Updates, leaves the permissions, and starts nothing.
                Assert.Equal((0x34u, (uint)TaskLogonType.Password), (r.Flags, r.LogonType));
                var credential = Assert.Single(r.Credentials!);
                if (credential.Password == "wrong")
                {
                    return (null, null, LogonFailure);
                }

                Passwords.Add($"{r.Path} {credential.UserId} {credential.Password}");
                return (r.Path, (TaskXmlErrorInfo?)null, 0u);
            });

        private static (uint, uint, string?[]?, uint) Page(string[] names) =>
            ((uint)names.Length, (uint)names.Length, names.Length == 0 ? null : names, 0);

        private static RpcService Names()
        {
            var domains = new ReferencedDomains
            {
                Domains =
                [
                    new PolicyDomain { Name = "EXAMPLE", Sid = Domain },
                    new PolicyDomain { Name = "PC1", Sid = Computer },
                ],
            };
            return new RpcService(Lsa.Interface)
                .Serve(Lsa.OpenPolicy2, (_, _) => (Handle(1), 0u))
                .Serve(Lsa.Close, (_, _) => (default(ContextHandle), 0u))
                .Serve(Lsa.QueryInformationPolicy, (_, r) => ((PolicyInformation?)(r.Class == 5
                    ? new PolicyInformation.AccountDomain(domains.Domains[1])
                    : new PolicyInformation.DnsDomain(
                        new PolicyDnsDomain { Name = "EXAMPLE", DnsDomainName = "example.com" })), 0u))
                .Serve(Lsa.LookupNames3, (_, r) =>
                {
                    var sids = r.Names.Select(name => Find(name!)).Select(sid => new TranslatedSid
                    {
                        Use = sid is null ? SidNameUse.Unknown : SidNameUse.User,
                        Sid = sid,
                        DomainIndex = sid is null ? -1 : 0,
                    });
                    return ((ReferencedDomains?)domains, (TranslatedSid[]?)[.. sids], 0u, LsaStatus.SomeNotMapped);
                })
                .Serve(Lsa.LookupSids2, (_, r) =>
                {
                    var name = new TranslatedName
                    {
                        Use = SidNameUse.User,
                        Name = "backup",
                        DomainIndex = r.Sids[0]!.ToString() == LocalBackup.ToString() ? 1 : 0,
                    };
                    return ((ReferencedDomains?)domains, (TranslatedName[]?)[name], 1u, 0u);
                });

            static RpcSid? Find(string name) => name.ToLowerInvariant() switch
            {
                @"example\backup" or "backup@example.com" or "night.jobs@example.com" => Backup,
                "backup" or @"pc1\backup" => LocalBackup,
                _ => null,
            };
        }
    }
}
