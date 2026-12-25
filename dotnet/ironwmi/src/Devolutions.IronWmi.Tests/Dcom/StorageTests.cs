using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Dcom.ServerClasses;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>The disks of a server, their partitions and volumes, as in Rust's <c>server_manager.rs</c>.</summary>
public class StorageTests
{
    private const string Status = "ExtendedStatus:string<MSFT_StorageExtendedStatus>";

    private readonly ServerClasses _server = new(StorageManager.Namespace);

    public StorageTests()
    {
        _server.AddClass("MSFT_StorageExtendedStatus", ["Message:string"]);
        _server.AddClass(
            "MSFT_Disk",
            [
                "*ObjectId:string", "Number:uint32", "FriendlyName:string", "SerialNumber:string", "Size:uint64",
                "LargestFreeExtent:uint64", "PartitionStyle:uint16", "NumberOfPartitions:uint32", "BusType:uint16",
                "IsOffline:boolean", "IsReadOnly:boolean", "IsBoot:boolean", "IsSystem:boolean", "HealthStatus:uint16",
            ],
            Method("Online", false, [], [Status]),
            Method("Offline", false, [], [Status]),
            Method("SetAttributes", false, ["IsReadOnly:boolean"], [Status]),
            Method("Initialize", false, ["PartitionStyle:uint16"], [Status]),
            Method(
                "CreatePartition",
                false,
                ["Size:uint64", "UseMaximumSize:boolean", "DriveLetter:char16", "AssignDriveLetter:boolean"],
                ["CreatedPartition:string<MSFT_Partition>", Status]));
        _server.AddClass(
            "MSFT_Partition",
            [
                "*ObjectId:string", "DiskNumber:uint32", "PartitionNumber:uint32", "DriveLetter:char16", "Offset:uint64",
                "Size:uint64", "GptType:string", "MbrType:uint16", "IsBoot:boolean", "IsSystem:boolean", "IsHidden:boolean",
                "IsReadOnly:boolean", "AccessPaths:string[]",
            ],
            Method("GetSupportedSize", false, [], ["SizeMin:uint64", "SizeMax:uint64", Status]),
            Method("Resize", false, ["Size:uint64"], [Status]));
        _server.AddClass(
            "MSFT_Volume",
            [
                "*ObjectId:string", "Path:string", "DriveLetter:char16", "FileSystemLabel:string", "FileSystem:string",
                "Size:uint64", "SizeRemaining:uint64", "AllocationUnitSize:uint32", "DriveType:uint32", "HealthStatus:uint16",
            ],
            Method(
                "Format",
                false,
                [
                    "FileSystem:string", "FileSystemLabel:string", "AllocationUnitSize:uint32", "Full:boolean",
                    "RunAsJob:boolean",
                ],
                ["CreatedStorageJob:reference", Status]));
        _server.AddClass(
            "MSFT_StorageJob",
            [
                "*ObjectId:string", "JobState:uint16", "PercentComplete:uint16", "ErrorCode:uint16", "ErrorDescription:string",
            ]);
        _server.Add("MSFT_StorageJob", ("ObjectId", "job"), ("JobState", "7"), ("PercentComplete", "100"));

        // Not in the order of their numbers.
        foreach (var (number, style, isOffline) in new[] { ("1", "2", "false"), ("0", "0", "true") })
        {
            _server.Add(
                "MSFT_Disk",
                ("ObjectId", ObjectId($"Disk{number}")),
                ("Number", number),
                ("FriendlyName", "Virtual HD"),
                ("Size", "137438953472"),
                ("PartitionStyle", style),
                ("IsOffline", isOffline),
                ("HealthStatus", "0"));
        }

        _server.Repository.Add(StorageManager.Namespace, Partition("2", "E"));
        _server.Repository.Add(StorageManager.Namespace, Partition("1", " "));
        _server.Add(
            "MSFT_Volume",
            ("ObjectId", ObjectId("Volume2")),
            ("Path", @"\\?\Volume{2}\"),
            ("DriveLetter", "E"),
            ("FileSystem", "NTFS"),
            ("FileSystemLabel", "Data"),
            ("Size", "1073737728"),
            ("SizeRemaining", "1000"),
            ("DriveType", "3"));
        foreach (var method in new[] { "Online", "Offline", "SetAttributes", "Initialize" })
        {
            On("MSFT_Disk", method, _ => []);
        }

        On("MSFT_Disk", "CreatePartition", _ => [("CreatedPartition", new Value.InstanceValue(Partition("2", "E")))]);
        On("MSFT_Partition", "GetSupportedSize", _ => [("SizeMin", Value.Text("1000")), ("SizeMax", Value.Text("5000000000"))]);
        On("MSFT_Partition", "Resize", input => input.Text("Size") switch
        {
            "1" => Failed("4097", "Size Not Supported"),
            "2" => Failed("2147942405", "Denied"),
            _ => [],
        });
        On("MSFT_Volume", "Format", input => input.Text("RunAsJob") == "true"
            ?
            [
                ("ReturnValue", Value.Text("4096")),
                ("CreatedStorageJob", new Value.ReferenceValue(
                    Reference.FromPath("MSFT_StorageJob.ObjectId=\"job\"", StorageManager.Namespace)!)),
            ]
            : []);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task DisksPartitionsAndVolumes(WmiTransport transport)
    {
        await using var host = await _server.StartAsync(transport);
        var storage = new StorageManager(host.Client);
        var disks = await storage.GetDisksAsync();
        Assert.Equal(
            [(0u, StoragePartitionStyle.None, true), (1u, StoragePartitionStyle.Gpt, false)],
            disks.Select(d => (d.Number, d.PartitionStyle, d.IsOffline)));
        Assert.Equal((137_438_953_472ul, StorageHealth.Healthy), (disks[0].Size, disks[0].Health));
        var partitions = await storage.GetPartitionsAsync();
        Assert.Equal([(1u, null), (2u, (char?)'E')], partitions.Select(p => (p.Number, p.DriveLetter)));
        var volume = Assert.Single(await storage.GetVolumesAsync());
        Assert.Equal((partitions[1].Volume, 'E', "Data"), (volume.Name, volume.DriveLetter, volume.Label));

        await storage.BringOnlineAsync(disks[0]);
        await storage.SetReadOnlyAsync(disks[0], false);
        await storage.InitializeEmptyDiskAsync(disks[0], StoragePartitionStyle.Gpt);

        // It has partitions.
        await Assert.ThrowsAsync<ArgumentException>(
            () => storage.InitializeEmptyDiskAsync(disks[1], StoragePartitionStyle.Gpt));
        var created = await storage.CreatePartitionAsync(disks[1], new() { Size = 1 << 30, DriveLetter = 'f' });

        // The path of one that a method gave.
        Assert.Equal((2u, partitions[1].Path), (created.Number, created.Path));
        await storage.CreatePartitionAsync(disks[0]);
        Assert.Equal((1000ul, 5_000_000_000ul), await storage.GetSupportedSizesAsync(created));
        await storage.ResizePartitionAsync(created, 5_000_000_000);
        var error = await Assert.ThrowsAsync<WmiJobException>(() => storage.ResizePartitionAsync(created, 1));
        Assert.Contains("Size Not Supported", error.Message, StringComparison.Ordinal);
        error = await Assert.ThrowsAsync<WmiJobException>(() => storage.ResizePartitionAsync(created, 2));
        Assert.Contains("Denied", error.Message, StringComparison.Ordinal);
        Assert.Equal(unchecked((int)0x8007_0005), error.HResult);
        await storage.FormatAndEraseVolumeAsync(volume, new() { Label = "New" });
        var progress = new Progress();
        await storage.FormatAndEraseVolumeAsync(
            volume, new() { Label = "New", IsFull = true, AllocationUnit = 65536 }, progress);
        Assert.Equal(100, progress.Percent);
        await storage.TakeOfflineAsync(disks[0]);
        Assert.Equal(
            [
                "Disk0 Online",
                "Disk0 SetAttributes IsReadOnly=false",
                "Disk0 Initialize PartitionStyle=2",
                "Disk1 CreatePartition DriveLetter=F Size=1073741824",
                "Disk0 CreatePartition UseMaximumSize=true",
                "Partition2 GetSupportedSize",
                "Partition2 Resize Size=5000000000",
                "Partition2 Resize Size=1",
                "Partition2 Resize Size=2",
                "Volume2 Format FileSystem=NTFS FileSystemLabel=New Full=false RunAsJob=false",
                "Volume2 Format AllocationUnitSize=65536 FileSystem=NTFS FileSystemLabel=New Full=true RunAsJob=true",
                "Disk0 Offline",
            ],
            _server.Calls);
    }

    private static (string Name, Value Value)[] Failed(string code, string reason) =>
    [
        ("ReturnValue", Value.Text(code)),
        ("ExtendedStatus", new Value.InstanceValue(New("MSFT_StorageExtendedStatus", ("Message", reason)))),
    ];

    private static string ObjectId(string kind) =>
        $$"""{1}\\SRV1\root/Microsoft/Windows/Storage/Providers_v2\WSP_Object.ObjectId="{a}:{{kind}}" """.TrimEnd();

    private static Instance Partition(string number, string letter) => New(
        "MSFT_Partition",
        ("ObjectId", ObjectId($"Partition{number}")),
        ("DiskNumber", "1"),
        ("PartitionNumber", number),
        ("DriveLetter", letter),
        ("Offset", $"{number}048576"),
        ("Size", "1073741824"))
        .With("AccessPaths", new Value.ArrayValue([Value.Text($@"{letter}:\"), Value.Text($$"""\\?\Volume{{{number}}}\""")]));

    /// <summary>Writes the call down. The method succeeds, unless what <paramref name="run"/> gives says otherwise.</summary>
    private void On(string className, string method, Func<Instance, (string Name, Value Value)[]> run) =>
        _server.Repository.OnMethod(StorageManager.Namespace, className, method, call =>
        {
            var kind = call.Target!.Text("ObjectId")!.Split(':')[^1].TrimEnd('"');
            var inputs = call.Input.Properties.Where(p => p.Value is Value.TextValue).OrderBy(p => p.Name, StringComparer.Ordinal);
            _server.Calls.Enqueue(
                $"{kind} {method}{string.Concat(inputs.Select(p => $" {p.Name}={((Value.TextValue)p.Value).Content}"))}");
            var output = run(call.Input);
            return output.Any(o => o.Name == "ReturnValue") ? output : [("ReturnValue", Value.Text("0")), .. output];
        });

    private sealed class Progress : IProgress<WmiJobStatus>
    {
        public int Percent { get; private set; }

        public void Report(WmiJobStatus value) => Percent = value.PercentComplete;
    }
}
