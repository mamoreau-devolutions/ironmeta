using System.Globalization;
using Devolutions.IronWmi.Cli;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Dcom;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Cli.Commands;
using static Devolutions.IronWmi.Tests.Dcom.ServerClasses;

namespace Devolutions.IronWmi.Tests.Cli;

/// <summary>
/// What a server is and has: the commands <c>overview</c> to <c>machines</c>. The objects, and the output, are those of Rust's
/// <c>ironwmi-cli/tests/server.rs</c>.
/// </summary>
public class ServerReportTests
{
    private const string Machine = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

    private readonly Repository _repository = new();

    [Theory]
    [InlineData("winrm")]
    [InlineData("dcom")]
    public async Task AllCommands(string transport)
    {
        AddServer();
        AddShares();
        AddFeatures();
        AddDisks();
        AddDfs();
        AddReplication();
        AddResources();
        AddMachines();
        await using var winRm = new TestServer(new WmiService(_repository));
        await using var dcom = new DcomHost(_repository);
        var address = $"127.0.0.1:{(transport == "winrm" ? winRm.Port : dcom.Port)}";
        string[] options = ["-t", transport, .. Ntlm];

        var transcript = "";
        foreach (var command in new[]
        {
            "overview", "shares", "features", "disks", "dfs", "replication", "resources", "machines",
        })
        {
            transcript += $"$ {command}\n{(await RunAsync([command, address, .. options])).Succeeded()}";
            transcript += $"$ {command} --json\n{(await RunAsync([command, address, "--json", .. options])).Succeeded()}";
        }

        var expected = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "cli", "server.txt"));
        Assert.Equal(expected.ReplaceLineEndings("\n"), transcript.ReplaceLineEndings("\n"));

        var elsewhere = await RunAsync(["shares", address, "-n", @"root\cimv2", .. options]);
        Assert.NotEqual(0, elsewhere.Code);
    }

    [Fact]
    public async Task JsonOfAnotherCommand() =>
        (await RunAsync(["query", "h", "q", "--json", .. Ntlm])).Failed(
            "--json is for the commands from overview to machines", 2);

    [Fact]
    public void DatesWordsAndQuotes()
    {
        Section[] sections =
        [
            new("things", "thing",
            [
                ("a",
                [
                    ("time", DateTimeOffset.Parse("2026-03-01T01:30:00.9+02:00", CultureInfo.InvariantCulture)),
                    ("kind", DfsNamespaceKind.DomainV2),
                    ("other", (ServerFeatureKind)9),
                    ("text", "a\"b\\c\né"),
                    ("letter", 'C'),
                    ("none", null),
                    ("list", new[] { "x", "y" }),
                ]),
            ]),
        ];
        Assert.Equal(
            """{"things":[{"time":"2026-02-28T23:30:00Z","kind":"domainV2","other":"9","text":"a\"b\\c\u000aé","letter":"C","none":null,"list":["x","y"]}]}"""
                + "\n",
            ServerReport.Json(sections));
        Assert.Equal(
            "thing a\n  time = 2026-02-28T23:30:00Z\n  kind = domainV2\n  other = 9\n  text = a\"b\\c\né\n  letter = C\n"
                + "  none = NULL\n  list = {x, y}\n",
            ServerReport.Text(sections));
    }

    /// <summary>A text, a date or an array of texts.</summary>
    private static Value Of(object value) => value switch
    {
        string text => Value.Text(text),
        string[] items => new Value.ArrayValue([.. items.Select(Value.Text)]),
        Instance[] items => new Value.ArrayValue([.. items.Select(i => new Value.InstanceValue(i))]),
        _ => (Value)value,
    };

    private static Value.DateTimeValue Date(string value) => new(value);

    /// <summary>A class with one object, whose properties are declared as in <see cref="ServerClasses.AddClass"/>.</summary>
    private void Add(string ns, string className, params (string Declaration, object Value)[] properties)
    {
        new ServerClasses(ns, _repository).AddClass(className, [.. properties.Select(p => p.Declaration)]);
        _repository.Add(
            ns,
            properties.Aggregate(
                Instance.New(className, ""), (i, p) => i.With(p.Declaration.Split(':')[0].TrimStart('*'), Of(p.Value))));
    }

    private void On(string ns, string className, string method, params (string Name, object Value)[] outputs) =>
        _repository.OnMethod(
            ns, className, method, _ => [("ReturnValue", Value.Text("0")), .. outputs.Select(o => (o.Name, Of(o.Value)))]);

    private void AddServer()
    {
        const string Ns = ServerOverview.Namespace;
        Add(
            Ns,
            "Win32_OperatingSystem",
            ("Caption:string", "Windows Server"),
            ("Version:string", "10.0.26100"),
            ("*CSName:string", "FS01"),
            ("LastBootUpTime:datetime", Date("2026-12-24T10:00:00+01:00")),
            ("LocalDateTime:datetime", Date("2026-12-24T11:30:00+01:00")),
            ("TotalVisibleMemorySize:uint64", "4194304"),
            ("FreePhysicalMemory:uint64", "1024"));
        Add(
            Ns,
            "Win32_ComputerSystem",
            ("*Domain:string", "contoso.com"),
            ("PartOfDomain:boolean", "true"),
            ("Manufacturer:string", "Contoso"),
            ("Model:string", "Model \"9\""),
            ("NumberOfLogicalProcessors:uint32", "8"));
        Add(
            Ns,
            "Win32_Service",
            ("*Name:string", "Spooler"),
            ("DisplayName:string", "Print Spooler"),
            ("State:string", "Stopped"),
            ("DelayedAutoStart:boolean", "false"),
            ("ExitCode:uint32", "1066"),
            ("ServiceSpecificExitCode:uint32", "5"),
            ("StartMode:string", "Auto"));
        Add(
            Ns,
            "Win32_QuickFixEngineering",
            ("*HotFixID:string", "KB1"),
            ("Description:string", "Update"),
            ("InstalledOn:string", "9/5/2026"),
            ("InstalledBy:string", @"CONTOSO\bob"));
        string[] value = ["hDefKey:uint32", "sSubKeyName:string", "sValueName:string"];
        new ServerClasses(Ns, _repository).AddClass(
            "StdRegProv",
            [],
            Method("EnumKey", true, value[..2], ["sNames:string[]"]),
            Method("GetStringValue", true, value, ["sValue:string"]),
            Method("GetMultiStringValue", true, value, ["sValue:string[]"]));
        On(Ns, "StdRegProv", "EnumKey", ("sNames", new[] { "RebootPending" }));
        On(Ns, "StdRegProv", "GetStringValue", ("sValue", "FS01"));
        On(Ns, "StdRegProv", "GetMultiStringValue", ("sValue", new[] { @"\??\C:\a", "" }));
    }

    private void AddShares() => Add(
        SmbShareManager.Namespace,
        "MSFT_SmbShare",
        ("*Name:string", "Données"),
        ("ScopeName:string", "*"),
        ("Path:string", @"D:\Data"),
        ("Description:string", "All"),
        ("FolderEnumerationMode:uint32", "0"),
        ("ConcurrentUserLimit:uint32", "10"),
        ("CurrentUsers:uint32", "2"),
        ("EncryptData:boolean", "true"),
        ("Special:boolean", "false"),
        ("Temporary:boolean", "false"));

    private void AddFeatures()
    {
        const string Ns = ServerFeatureManager.Namespace;
        const string Component = "MSFT_ServerManagerServerComponent";
        const string Descriptor = "MSFT_ServerManagerServerComponentDescriptor_Web_Server";
        var classes = new ServerClasses(Ns, _repository);
        classes.AddClass("MSFT_ServerManagerRequestGuid", ["HighHalf:uint64", "LowHalf:uint64"]);
        classes.AddClass(Descriptor, []);
        classes.AddClass("MSFT_ServerManagerRequestState", ["RequestState:uint8"]);
        classes.AddClass(
            Component,
            [
                "UniqueName:string", "DisplayName:string", "FeatureType:uint8", "Installed:uint8", "ParentName:string",
                "Description:string", "ConfigurationStatus:uint8", $"Descriptor:string<{Descriptor}>",
            ]);
        classes.AddClass(
            "MSFT_ServerManagerDeploymentTasks",
            [],
            Method(
                "GetServerComponentsAsync",
                true,
                ["RequestGuid:string<MSFT_ServerManagerRequestGuid>"],
                [$"ServerComponents:string<{Component}>[]", "EnumerationState:string<MSFT_ServerManagerRequestState>"]));
        On(
            Ns,
            "MSFT_ServerManagerDeploymentTasks",
            "GetServerComponentsAsync",
            ("ServerComponents", new[]
            {
                Feature("Web-Server", "Web Server (IIS)", "0", "1", ""),

                // More than the 512,000 octets that an answer over WinRM has by default, as on Windows.
                Feature("Web-Ftp", "FTP Server", "1", "5", "Web-Server")
                    .With("Description", Value.Text(new string('x', 600_000))),
            }),
            ("EnumerationState", new Value.InstanceValue(New("MSFT_ServerManagerRequestState", ("RequestState", "1")))));

        static Instance Feature(string name, string displayName, string kind, string state, string parent) =>
            New(
                Component,
                ("UniqueName", name),
                ("DisplayName", displayName),
                ("FeatureType", kind),
                ("Installed", state),
                ("ParentName", parent),
                ("ConfigurationStatus", "1")).With("Descriptor", new Value.InstanceValue(New(Descriptor)));
    }

    private void AddDisks()
    {
        const string Ns = StorageManager.Namespace;
        Add(
            Ns,
            "MSFT_Disk",
            ("*ObjectId:string", "d0"),
            ("Number:uint32", "0"),
            ("FriendlyName:string", "Virtual HD"),
            ("SerialNumber:string", "S1"),
            ("Size:uint64", "137438953472"),
            ("LargestFreeExtent:uint64", "1048576"),
            ("PartitionStyle:uint16", "2"),
            ("IsBoot:boolean", "true"),
            ("HealthStatus:uint16", "0"));
        Add(
            Ns,
            "MSFT_Partition",
            ("*ObjectId:string", "p1"),
            ("DiskNumber:uint32", "0"),
            ("PartitionNumber:uint32", "1"),
            ("DriveLetter:char16", "C"),
            ("Offset:uint64", "1048576"),
            ("Size:uint64", "137436856320"),
            ("IsHidden:boolean", "false"),
            ("AccessPaths:string[]", new[] { @"C:\", @"\\?\Volume{1}\" }));
        Add(
            Ns,
            "MSFT_Volume",
            ("*ObjectId:string", "v1"),
            ("Path:string", @"\\?\Volume{1}\"),
            ("FileSystemLabel:string", ""),
            ("FileSystem:string", "NTFS"),
            ("Size:uint64", "137436852224"),
            ("SizeRemaining:uint64", "1000"),
            ("HealthStatus:uint16", "1"));
    }

    private void AddDfs()
    {
        const string Ns = DfsNamespaceManager.Namespace;
        const string Root = @"\\contoso.com\files";
        const string Folder = Root + @"\bob";
        Add(
            Ns,
            "MSFT_DFSNamespace",
            ("*NamespacePath:string", Root),
            ("Type:uint32", "2"),
            ("Description:string", "Files"),
            ("State:uint32", "1"),
            ("Flags:uint32", "0"));
        string[] target =
        [
            "*NamespacePath:string", "*TargetPath:string", "State:uint32", "ReferralPriorityClass:uint32",
            "ReferralPriorityRank:uint32",
        ];
        Get("RootTarget", target, "NamespaceRoot", "GetNamespaceRootTarget", ("NamespacePath", Root), ("TargetPath", @"\\FS01\files"));
        Get(
            "Folder",
            ["*NamespacePath:string", "Description:string", "State:uint32", "Flags:uint32"],
            "NamespacePath",
            "GetNamespaceFolder",
            ("NamespacePath", Folder));
        Get("FolderTarget", target, "NamespacePath", "GetNamespaceFolderTarget", ("NamespacePath", Folder), ("TargetPath", @"\\FS02\bob"));

        void Get(string name, string[] properties, string input, string method, params (string Name, string Value)[] found)
        {
            var className = $"MSFT_DFSNamespace{name}";
            new ServerClasses(Ns, _repository).AddClass(
                className, properties, Method(method, true, [$"{input}:string"], [$"Output:string<{className}>[]"]));
            On(Ns, className, method, ("Output", new[] { New(className, [("State", "1"), .. found]) }));
        }
    }

    private void AddReplication()
    {
        const string Ns = DfsReplicationManager.Namespace;
        Add(
            Ns,
            "DfsrInfo",
            ("*Id:uint32", "1"),
            ("State:uint32", "1"),
            ("ServiceStartTime:datetime", Date("2026-12-24T10:00:00Z")),
            ("LastErrorCode:uint32", "0"));
        Add(
            Ns,
            "DfsrReplicatedFolderConfig",
            ("*ReplicatedFolderGuid:string", "F1"),
            ("ReplicationGroupGuid:string", "G1"),
            ("ReplicatedFolderName:string", "Data"),
            ("RootPath:string", @"D:\Data"),
            ("StagingSizeInMb:uint32", "4096"),
            ("Enabled:boolean", "true"),
            ("ReadOnly:boolean", "false"),
            ("IsPrimary:boolean", "true"));
        Add(
            Ns,
            "DfsrReplicatedFolderInfo",
            ("*ReplicatedFolderGuid:string", "F1"),
            ("ReplicationGroupGuid:string", "G1"),
            ("State:uint32", "4"),
            ("CurrentStageSizeInMb:uint32", "12"),
            ("LastErrorCode:uint32", "0"));
        Add(
            Ns,
            "DfsrConnectionConfig",
            ("*ConnectionGuid:string", "C1"),
            ("ReplicationGroupGuid:string", "G1"),
            ("PartnerName:string", "FS02"),
            ("PartnerDn:string", ""),
            ("Inbound:boolean", "true"),
            ("Enabled:boolean", "true"));
        new ServerClasses(Ns, _repository).AddClass("DfsrConnectionInfo", ["*ConnectionGuid:string", "State:uint32"]);
    }

    private void AddResources()
    {
        const string Ns = FileResourceManager.Namespace;
        Add(
            Ns,
            "MSFT_FSRMQuota",
            ("*Path:string", @"D:\Home"),
            ("Description:string", ""),
            ("Size:uint64", "5368709120"),
            ("Usage:uint64", "1024"),
            ("PeakUsage:uint64", "2048"),
            ("SoftLimit:boolean", "false"),
            ("Disabled:boolean", "false"),
            ("Template:string", "Home"),
            ("MatchesTemplate:boolean", "true"));
        Add(
            Ns,
            "MSFT_FSRMFileScreen",
            ("*Path:string", @"D:\Home"),
            ("Description:string", ""),
            ("Active:boolean", "true"),
            ("IncludeGroup:string[]", new[] { "Audio", "Video" }),
            ("Template:string", ""),
            ("MatchesTemplate:boolean", "false"));
        Add(
            Ns,
            "MSFT_FSRMFileGroup",
            ("*Name:string", "Audio"),
            ("Description:string", ""),
            ("IncludePattern:string[]", new[] { "*.mp3", "*.wav" }),
            ("ExcludePattern:string[]", Value.Null));
        Add(
            Ns,
            "MSFT_FSRMStorageReport",
            ("*Name:string", "Large"),
            ("Namespace:string[]", new[] { @"D:\", @"E:\" }),
            ("Status:uint32", "1"),
            ("LastRun:datetime", Date("2026-12-01T00:00:00Z")),
            ("LastError:string", ""));
    }

    private void AddMachines()
    {
        const string Ns = HyperVManager.Namespace;
        const string Service = "Msvm_VirtualSystemManagementService";
        const string Summary = "Msvm_SummaryInformation";
        var classes = new ServerClasses(Ns, _repository);
        classes.AddClass(
            Summary,
            [
                "Name:string", "ElementName:string", "EnabledState:uint16", "NumberOfProcessors:uint16",
                "ProcessorLoad:uint16", "MemoryUsage:uint64", "UpTime:uint64", "GuestOperatingSystem:string",
                "StatusDescriptions:string[]",
            ]);
        classes.AddClass(
            Service,
            ["*Name:string"],
            Method(
                "GetSummaryInformation", false, ["RequestedInformation:uint32[]"], [$"SummaryInformation:string<{Summary}>[]"]));
        classes.Add(Service, ("Name", "vmms"));
        On(
            Ns,
            Service,
            "GetSummaryInformation",
            ("SummaryInformation", new[]
            {
                New(
                    Summary,
                    ("Name", Machine),
                    ("ElementName", "web"),
                    ("EnabledState", "2"),
                    ("NumberOfProcessors", "4"),
                    ("ProcessorLoad", "7"),
                    ("MemoryUsage", "2048"),
                    ("UpTime", "90500"),
                    ("GuestOperatingSystem", "Linux"))

                    // As many machines have.
                    .With("StatusDescriptions", Of(new[] { new string('x', 600_000) })),
            }));
        Add(
            Ns,
            "Msvm_GuestNetworkAdapterConfiguration",
            ("*InstanceID:string", $@"Microsoft:GuestNetwork\{Machine}\A"),
            ("IPAddresses:string[]", new[] { "10.0.0.5", "fe80::1" }));
    }
}
