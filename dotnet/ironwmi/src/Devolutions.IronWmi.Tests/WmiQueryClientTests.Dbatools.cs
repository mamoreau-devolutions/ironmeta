using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests;

/// <summary>What dbatools reads and calls, on a server that the live tests have and on the test servers.</summary>
public partial class WmiQueryClientTests
{
    private const string Firewall = @"root\StandardCimv2";
    private const string SqlServer = @"root\Microsoft\SQLServer";
    private const string Cluster = @"root\MSCluster";
    private const string Reports = @"root\Microsoft\SQLServer\ReportServer\RS_SSRS\v15\Admin";
    private const uint LocalMachine = 0x8000_0002;

    /// <summary>The classes of a cluster that are only read, besides the resources and their disks.</summary>
    private static readonly string[] ClusterClasses =
    [
        "MSCluster_Cluster",
        "MSCluster_Node",
        "MSCluster_ResourceGroup",
        "MSCluster_ResourceType",
        "MSCluster_Network",
        "MSCluster_NetworkInterface",
        "MSCluster_AvailableDisk",
        "MSCluster_ClusterSharedVolume",
    ];

    /// <summary>
    /// The server of the live tests, or that of SQL Server (<c>IRONWMI_SQLSERVER_TEST_HOST</c>), whose firewall lets DCOM in if
    /// <c>IRONWMI_SQLSERVER_TEST_DCOM</c> is set.
    /// </summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhatDbatoolsReads(bool isSqlServer)
    {
        var server = isSqlServer ? Environment.GetEnvironmentVariable("IRONWMI_SQLSERVER_TEST_HOST") : null;
        Skip.If(
            isSqlServer && (string.IsNullOrEmpty(server) || Environment.GetEnvironmentVariable("IRONWMI_SQLSERVER_TEST_DCOM") is null),
            "no SQL Server");
        var (first, second) = await ConnectToWindowsAsync(server);
        await using (first)
        await using (second)
        {
            (string Namespace, string Query, string[] Changing)[] queries =
            [
                (Namespace, "SELECT * FROM Win32_ComputerSystem", []),
                (Namespace, "SELECT * FROM Win32_Processor", ["LoadPercentage"]),
                (Namespace, "SELECT Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, CurrentTimeZone, "
                    + "Locale, TotalVisibleMemorySize FROM Win32_OperatingSystem", []),
                (Namespace, "SELECT * FROM Win32_TimeZone", []),
                (Namespace, "SELECT * FROM Win32_PhysicalMemory", []),
                (Namespace, "SELECT * FROM Win32_SystemServices", []),
                (Namespace, "SELECT * FROM Win32_Volume WHERE FileSystem='NTFS'", ["FreeSpace"]),
                (Namespace, "SELECT * FROM Win32_Volume WHERE DriveType = 2 OR DriveType = 3", ["FreeSpace"]),
                (Namespace, "SELECT * FROM Win32_MountPoint", []),
                (Namespace, "SELECT * FROM Win32_DiskPartition", []),
                (Namespace, "SELECT * FROM Win32_PageFile", []),
                (Namespace, "SELECT * FROM Win32_PageFileUsage", ["CurrentUsage", "PeakUsage"]),
                (Namespace, "SELECT * FROM Win32_PageFileSetting", []),
                (Namespace, "SELECT * FROM Win32_Service WHERE DisplayName LIKE '%SQL%'", []),
                (Namespace, "SELECT State FROM Win32_Service WHERE Name = 'MSDTC'", []),
                (@"root\cimv2\power", "SELECT * FROM Win32_PowerPlan", []),
                (@"root\Microsoft", "SELECT * FROM __NAMESPACE", []),
                (Firewall, "SELECT * FROM MSFT_NetFirewallRule WHERE DisplayGroup LIKE 'Windows Management%'", []),
            ];
            string[] optional = ["PageFile", "PhysicalMemory", "MountPoint", "%SQL%"];
            foreach (var (ns, query, changing) in queries)
            {
                var rows = await SameRowsAsync(first, second, query, ns, changing);
                Assert.True(rows.Count > 0 || optional.Any(query.Contains), query);
            }

            foreach (var client in new[] { first, second })
            {
                await ReadsWhatChangesAsync(client);
                await FollowsAsync(client);
            }

            if (isSqlServer)
            {
                await ReadsSqlServerAsync(first, second);
            }
        }
    }

    /// <summary>These come and go between two queries.</summary>
    private static async Task ReadsWhatChangesAsync(WmiQueryClient client)
    {
        foreach (var query in new[]
        {
            "SELECT * FROM Win32_Process",
            "SELECT * FROM Win32_PerfFormattedData_PerfProc_Thread WHERE Name LIKE 'svchost%'",
            "SELECT * FROM Win32_PerfFormattedData_Tcpip_NetworkInterface",
        })
        {
            var rows = await client.QueryAsync(query).ToListAsync();
            Assert.NotEmpty(rows);
            Assert.All(rows, row => Assert.NotNull(row.Path));
        }
    }

    /// <summary>From a partition to its volumes, and from a rule to its ports and its program.</summary>
    private static async Task FollowsAsync(WmiQueryClient client)
    {
        var volumes = 0;
        foreach (var partition in await client.QueryAsync("SELECT Name FROM Win32_DiskPartition").ToListAsync())
        {
            var filter = new AssociationFilter { AssociationClass = "Win32_LogicalDiskToPartition" };
            volumes += (await client.AssociatorsAsync(partition, filter).ToListAsync()).Count;
        }

        Assert.True(volumes > 0);
        const string Query = "SELECT DisplayName FROM MSFT_NetFirewallRule WHERE InstanceID = 'WMI-RPCSS-In-TCP'";
        var rule = Assert.Single(await client.QueryAsync(Query, Firewall).ToListAsync());
        foreach (var (name, property, value) in new[]
        {
            ("MSFT_NetProtocolPortFilter", "Protocol", "TCP"),
            ("MSFT_NetApplicationFilter", "AppPath", @"%SystemRoot%\system32\svchost.exe"),
        })
        {
            var filter = Assert.Single(await client.AssociatorsAsync(rule, new() { ResultClass = name }).ToListAsync());
            Assert.Equal(value, filter.GetString(property), ignoreCase: true);
        }
    }

    private static async Task ReadsSqlServerAsync(WmiQueryClient first, WmiQueryClient second)
    {
        const string Query = "SELECT Name FROM __NAMESPACE WHERE Name LIKE 'ComputerManagement%'";
        var name = (await SameRowsAsync(first, second, Query, SqlServer))[^1].GetString("Name");
        string[] optional = ["ClientNetworkProtocol", "SqlServerAlias", "HADRServiceSettings"];
        foreach (var className in new[]
        {
            "SqlService",
            "SqlServiceAdvancedProperty",
            "ServerSettings",
            "ServerNetworkProtocol",
            "ServerNetworkProtocolProperty",
            "ServerNetworkProtocolIPAddress",
            "ClientNetworkProtocol",
            "SqlServerAlias",
            "FilestreamSettings",
            "HADRServiceSettings",
        })
        {
            var rows = await SameRowsAsync(first, second, $"SELECT * FROM {className}", $@"{SqlServer}\{name}");
            Assert.True(rows.Count > 0 || optional.Contains(className), className);
        }
    }

    /// <summary>The methods, on what a query gave, with what the server already has.</summary>
    [SkippableFact]
    public async Task WhatDbatoolsCalls()
    {
        var (first, second) = await ConnectToWindowsAsync();
        await using (first)
        await using (second)
        {
            foreach (var client in new[] { first, second })
            {
                // One runs already, the other does not run.
                foreach (var (condition, method, status) in new[]
                {
                    ("Name = 'LanmanWorkstation'", "StartService", 10u),
                    ("Name = 'RemoteAccess' AND State = 'Stopped'", "StopService", 5u),
                })
                {
                    var query = $"SELECT State FROM Win32_Service WHERE {condition}";
                    var row = Assert.Single(await client.QueryAsync(query).ToListAsync());
                    var service = await client.GetAsync(row);
                    var mode = service.GetString("StartMode");
                    var output = await client.InvokeAsync(
                        row, "ChangeStartMode", [("StartMode", mode == "Auto" ? "Automatic" : mode)]);
                    Assert.Equal(0u, output["ReturnValue"]);
                    Assert.Equal(status, (await client.InvokeAsync(row, method))["ReturnValue"]);
                    AssertSame(service, await client.GetAsync(row));
                }

                foreach (var ns in new[] { Namespace, @"root\default" })
                {
                    Task<WmiRow> CallAsync(string method, params (string, object?)[] more) => client.InvokeAsync(
                        $"{ns}:StdRegProv",
                        method,
                        [("hDefKey", LocalMachine), ("sSubKeyName", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion"), .. more]);
                    Assert.Contains("CurrentBuild", Assert.IsType<string[]>((await CallAsync("EnumValues"))["sNames"]));
                    var build = (await CallAsync("GetStringValue", ("sValueName", "CurrentBuild"))).GetString("sValue");
                    Assert.True(uint.TryParse(build, out _), build);
                    var none = await CallAsync("GetStringValue", ("sValueName", "IronWmi None"));
                    Assert.Equal((1u, null), (none["ReturnValue"], none["sValue"]));
                }
            }
        }
    }

    /// <summary>A service that Windows has only for old programs, and that does nothing: it is stopped before and after.</summary>
    /// <remarks>On <c>IRONWMI_SERVICE_TEST_HOST</c> only, which is not the server of the other tests by default.</remarks>
    [SkippableFact]
    public async Task AServiceThatDbatoolsStartsAndStops()
    {
        const string Service = "Win32_Service.Name='RpcLocator'";
        var server = Environment.GetEnvironmentVariable("IRONWMI_SERVICE_TEST_HOST");
        Skip.If(string.IsNullOrEmpty(server), "IRONWMI_SERVICE_TEST_HOST is not set");
        var (first, second) = await ConnectToWindowsAsync(server);
        await using (first)
        await using (second)
        {
            foreach (var client in new[] { first, second })
            {
                var before = await client.GetAsync(Service);
                Assert.Equal("Stopped", before.GetString("State"));
                try
                {
                    Assert.Equal(0u, (await client.InvokeAsync(Service, "StartService"))["ReturnValue"]);
                    await WaitForAsync(client, "Running");
                }
                finally
                {
                    Assert.Equal(0u, (await client.InvokeAsync(Service, "StopService"))["ReturnValue"]);
                    await WaitForAsync(client, "Stopped");
                }

                // Its exit code was that it never ran.
                var after = await client.GetAsync(Service);
                Assert.Equal(before.GetString("StartMode"), after.GetString("StartMode"));
                Assert.Equal(0u, after["ExitCode"]);
            }
        }

        static async Task WaitForAsync(WmiQueryClient client, string state)
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            while ((await client.GetAsync(Service, limit.Token)).GetString("State") != state)
            {
                await Task.Delay(500, limit.Token);
            }
        }
    }

    /// <summary>
    /// An alias of the clients on the computer of SQL Server, which nothing uses: with <c>IRONWMI_SQLSERVER_TEST_WRITE</c>.
    /// A computer without protocols of clients takes no alias, from Windows' own client neither.
    /// </summary>
    [SkippableFact]
    public async Task AnAliasThatDbatoolsCreatesAndRemoves()
    {
        var server = Environment.GetEnvironmentVariable("IRONWMI_SQLSERVER_TEST_HOST");
        Skip.If(
            string.IsNullOrEmpty(server)
                || Environment.GetEnvironmentVariable("IRONWMI_SQLSERVER_TEST_DCOM") is null
                || Environment.GetEnvironmentVariable("IRONWMI_SQLSERVER_TEST_WRITE") != "1",
            "no SQL Server to write to");
        var (first, second) = await ConnectToWindowsAsync(server);
        await using (first)
        await using (second)
        {
            foreach (var client in new[] { first, second })
            {
                const string Names = "SELECT Name FROM __NAMESPACE WHERE Name LIKE 'ComputerManagement%'";
                var ns = $@"{SqlServer}\{(await client.QueryAsync(Names, SqlServer).ToListAsync())[^1].GetString("Name")}";
                var before = await PathsAsync();
                var alias = $"ironwmi-test-{client.Transport}-{Environment.ProcessId}";
                (string Name, object? Value)[] properties =
                [
                    ("AliasName", alias),
                    ("ServerName", "ironwmi.invalid"),
                    ("ProtocolName", "tcp"),
                    ("ConnectionString", "51433"),
                ];
                if (await client.QueryAsync("SELECT * FROM ClientNetworkProtocol", ns).CountAsync() == 0)
                {
                    var error = await Assert.ThrowsAnyAsync<Exception>(() => client.CreateAsync($"{ns}:SqlServerAlias", properties));
                    Assert.Equal(CimStatus.InvalidParameter, WmiError.StatusOf(error));
                    Assert.Equal(before, await PathsAsync());
                    continue;
                }

                var path = await client.CreateAsync($"{ns}:SqlServerAlias", properties);
                try
                {
                    var query = $"SELECT * FROM SqlServerAlias WHERE AliasName = '{alias}'";
                    var row = Assert.Single(await client.QueryAsync(query, ns).ToListAsync());
                    AssertSame(row, await client.GetAsync(path));
                    Assert.All(properties, property => Assert.Equal(property.Value, row[property.Name]));
                }
                finally
                {
                    await client.DeleteAsync(path);
                }

                Assert.Equal(before, await PathsAsync());

                async Task<List<string?>> PathsAsync() =>
                    [.. (await client.QueryAsync("SELECT * FROM SqlServerAlias", ns).ToListAsync()).Select(row => row.Path)];
            }
        }
    }

    /// <summary>The lab of the live tests has neither a failover cluster nor Reporting Services.</summary>
    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ClustersAndReportingServices(WmiTransport transport)
    {
        var repository = CreateClusters();
        await using var winRm = new TestServer(new WmiService(repository));
        await using var dcom = new DcomHost(repository);
        var options = transport == WmiTransport.WinRm
            ? winRm.Client()
            : winRm.Client() with { Connector = new Failing(new IOException()) };
        await using var client = await WmiQueryClient.ConnectAsync(options, dcom.Client with { Namespace = Cluster });
        Assert.Equal(transport, client.Transport);

        foreach (var name in ClusterClasses)
        {
            var only = Assert.Single(await client.QueryAsync($"SELECT * FROM {name}").ToListAsync());
            Assert.Equal((name, $"of {name}"), (only.ClassName, only["Name"]));
        }

        var error = await Assert.ThrowsAnyAsync<Exception>(
            async () => await client.QueryAsync("SELECT * FROM MSCluster_Nodes").ToListAsync());
        Assert.Equal(CimStatus.InvalidClass, WmiError.StatusOf(error));

        const string Witness = """SELECT * FROM MSCluster_Resource WHERE Type = "File Share Witness" """;
        Assert.Equal("Witness", Assert.Single(await client.QueryAsync(Witness).ToListAsync())["Name"]);
        const string Disks = "SELECT Name FROM MSCluster_Resource WHERE Type = 'Physical Disk'";
        var row = Assert.Single(await client.QueryAsync(Disks).ToListAsync());
        foreach (var name in new[] { "MSCluster_Disk", "MSCluster_DiskPartition" })
        {
            row = Assert.Single(await client.AssociatorsAsync(row, new() { ResultClass = name }).ToListAsync());
            Assert.Equal((Cluster, name), (row.Namespace, row.ClassName));
        }

        Assert.Equal(1_048_576ul, row["TotalSize"]);
        var setting = await client.QueryAsync("SELECT * FROM MSReportServer_ConfigurationSetting", Reports).ToListAsync();
        Assert.Equal("SSRS", Assert.Single(setting)["InstanceName"]);
    }

    private static Repository CreateClusters()
    {
        const string Key = """<QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>""";
        var repository = new Repository();
        void AddClass(string ns, string name, string key) => repository.AddClass(ns, $"""
            <CLASS NAME="{name}"><PROPERTY NAME="{key}" TYPE="string">{Key}</PROPERTY>
            <PROPERTY NAME="Type" TYPE="string"></PROPERTY><PROPERTY NAME="TotalSize" TYPE="uint64"></PROPERTY></CLASS>
            """);
        void AddLink(string name, (string Class, string Key, string Value) from, (string Class, string Key, string Value) to)
        {
            repository.AddClass(Cluster, $"""
                <CLASS NAME="{name}">
                <PROPERTY.REFERENCE NAME="GroupComponent" REFERENCECLASS="{from.Class}">{Key}</PROPERTY.REFERENCE>
                <PROPERTY.REFERENCE NAME="PartComponent" REFERENCECLASS="{to.Class}">{Key}</PROPERTY.REFERENCE></CLASS>
                """);
            repository.Add(Cluster, Instance.New(name, "").With("GroupComponent", End(from)).With("PartComponent", End(to)));
        }

        static Value End((string Class, string Key, string Value) end) =>
            new Value.ReferenceValue(Reference.New(Cluster, end.Class, [(end.Key, end.Value)]));

        foreach (var name in ClusterClasses)
        {
            AddClass(Cluster, name, "Name");
            repository.Add(Cluster, Instance.New(name, "").With("Name", Value.Text($"of {name}")));
        }

        AddClass(Cluster, "MSCluster_Resource", "Name");
        AddClass(Cluster, "MSCluster_Disk", "ID");
        AddClass(Cluster, "MSCluster_DiskPartition", "Path");
        AddClass(Reports, "MSReportServer_ConfigurationSetting", "InstanceName");
        foreach (var (name, type) in new[] { ("Cluster Disk 1", "Physical Disk"), ("Witness", "File Share Witness") })
        {
            repository.Add(Cluster, Instance.New("MSCluster_Resource", "")
                .With("Name", Value.Text(name))
                .With("Type", Value.Text(type)));
        }

        repository.Add(Cluster, Instance.New("MSCluster_Disk", "").With("ID", Value.Text("1234")));
        repository.Add(Cluster, Instance.New("MSCluster_DiskPartition", "")
            .With("Path", Value.Text("E:"))
            .With("TotalSize", Value.Text("1048576")));
        repository.Add(Reports, Instance.New("MSReportServer_ConfigurationSetting", "").With("InstanceName", Value.Text("SSRS")));
        var disk = ("MSCluster_Disk", "ID", "1234");
        AddLink("MSCluster_ResourceToDisk", ("MSCluster_Resource", "Name", "Cluster Disk 1"), disk);
        AddLink("MSCluster_DiskToDiskPartition", disk, ("MSCluster_DiskPartition", "Path", "E:"));
        return repository;
    }
}
