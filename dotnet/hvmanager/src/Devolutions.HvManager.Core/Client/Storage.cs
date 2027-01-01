using System.Globalization;

namespace Devolutions.HvManager.Core;

// Virtual hard disk and floppy disk files of the host, with Msvm_ImageManagementService: the Rust client/storage.rs.
public sealed partial class HyperVClient
{
    private const string VhdSettingsClass = "Msvm_VirtualHardDiskSettingData";

    /// <summary>Create a blank 1.44 MB Virtual Floppy Disk (<c>.vfd</c>) on the Hyper-V host.</summary>
    public async Task CreateVirtualFloppyDiskAsync(string path, CancellationToken cancellationToken = default)
    {
        RequireStorageText(path, "Enter the path of the floppy disk.");
        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "CreateVirtualFloppyDisk", [("Path", path.Trim())], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The disks of the host, to copy one. Only an administrator sees them.</summary>
    public async Task<IReadOnlyList<PhysicalDisk>> ListPhysicalDisksAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QueryInAsync(Cimv2Ns, "SELECT DeviceID, Model, Size FROM Win32_DiskDrive", cancellationToken)
            .ConfigureAwait(false);
        return
        [
            .. rows
                .Select(row => new PhysicalDisk
                {
                    Path = row.Text("DeviceID"),
                    Name = row.Text("Model"),
                    SizeBytes = row.Number<ulong>("Size"),
                })
                .OrderBy(d => d.Path.Length)
                .ThenBy(d => d.Path, StringComparer.Ordinal),
        ];
    }

    /// <summary>Inspect a virtual hard disk file on the Hyper-V host.</summary>
    public async Task<VirtualHardDiskInfo> InspectVhdAsync(string path, CancellationToken cancellationToken = default)
    {
        RequireStorageText(path, "Enter the path of the virtual hard disk.");
        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        (string Name, object? Value)[] arguments = [("Path", path.Trim())];
        var output = await _wmi.InvokeAsync(service, "GetVirtualHardDiskSettingData", arguments, cancellationToken)
            .ConfigureAwait(false);
        CheckReturn(output, "GetVirtualHardDiskSettingData");
        var settings = output.Text("SettingData");
        output = await _wmi.InvokeAsync(service, "GetVirtualHardDiskState", arguments, cancellationToken).ConfigureAwait(false);

        // A disk whose parent is missing has no state.
        var state = output.ReturnValue() == 0 ? output.Text("State") : "";

        uint? Small(string xml, string name) => ExtractCimXmlU64(xml, name) is { } value && value <= uint.MaxValue ? (uint)value : null;
        ushort? Code(string name) => ExtractCimXmlU64(settings, name) is { } value && value <= ushort.MaxValue ? (ushort)value : null;

        var info = new VirtualHardDiskInfo
        {
            Path = ExtractCimXmlProp(settings, "Path") ?? path.Trim(),
            Format = Code("Format") is { } format ? VhdFormats.FromCim(format) : VhdFormat.Vhdx,
            DiskType = Code("Type") is { } type ? VhdTypes.FromCim(type) : VhdType.Dynamic,
            MaxInternalSizeBytes = ExtractCimXmlU64(settings, "MaxInternalSize") ?? 0,
            FileSizeBytes = ExtractCimXmlU64(state, "FileSize") ?? 0,
            MinInternalSizeBytes = ExtractCimXmlU64(state, "MinInternalSize"),
            ParentPath = ExtractCimXmlProp(settings, "ParentPath") ?? "",
            BlockSizeBytes = Small(settings, "BlockSize") ?? 0,
            LogicalSectorSize = Small(settings, "LogicalSectorSize") ?? 0,
            PhysicalSectorSize = Small(settings, "PhysicalSectorSize") ?? 0,
            FragmentationPercent = Small(state, "FragmentationPercentage"),
            InUse = ExtractCimXmlProp(state, "InUse") is { } inUse && inUse.Equals("true", StringComparison.OrdinalIgnoreCase),
        };
        if (info.DiskType == VhdType.Differencing && !info.InUse)
        {
            try
            {
                await RunJobAsync(service, "ValidateVirtualHardDisk", arguments, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                info = info with { ChainProblem = e.Message };
            }
        }

        return info;
    }

    /// <summary>Create a virtual hard disk on the Hyper-V host.</summary>
    public async Task CreateVhdAsync(NewVhdSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        RequireStorageText(spec.Path, "Enter the path of the virtual hard disk.");
        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        var properties = new List<(string Name, object? Value)>
        {
            ("Path", spec.Path.Trim()),
            ("Format", (ushort)spec.Format),
        };
        switch (spec.Content)
        {
            case NewVhdContent.BlankContent { SizeBytes: var sizeBytes }:
                properties.Add(("Type", (ushort)spec.DiskType));
                properties.Add(("MaxInternalSize", sizeBytes));
                break;
            case NewVhdContent.DifferencesContent { ParentPath: var parentPath }:
                RequireStorageText(parentPath, "Enter the path of the parent disk.");
                properties.Add(("Type", (ushort)VhdType.Differencing));
                properties.Add(("ParentPath", parentPath.Trim()));
                break;
            case NewVhdContent.CopyContent { SourcePath: var sourcePath }:
                RequireStorageText(sourcePath, "Choose the disk to copy.");
                await ConvertVhdAsync(service, sourcePath, spec.Path, spec.Format, spec.DiskType, "", cancellationToken)
                    .ConfigureAwait(false);
                return;
            default:
                throw new ArgumentException("Unknown content of a virtual hard disk.", nameof(spec));
        }

        var xml = await _wmi.ToCimXmlAsync(VhdSettingsClass, properties, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "CreateVirtualHardDisk", [("VirtualDiskSettingData", xml)], cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task ConvertVhdAsync(
        string service,
        string source,
        string destination,
        VhdFormat format,
        VhdType diskType,
        string parent,
        CancellationToken cancellationToken)
    {
        RequireStorageText(destination, "Enter the path of the new disk.");
        var properties = new List<(string Name, object? Value)>
        {
            ("Path", destination.Trim()),
            ("Format", (ushort)format),
            ("Type", (ushort)diskType),
        };
        if (diskType == VhdType.Differencing)
        {
            RequireStorageText(parent, "Enter the path of the parent disk.");
            properties.Add(("ParentPath", parent.Trim()));
        }

        var xml = await _wmi.ToCimXmlAsync(VhdSettingsClass, properties, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(
            service,
            "ConvertVirtualHardDisk",
            [("SourcePath", source.Trim()), ("VirtualDiskSettingData", xml)],
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Run an operation of the Edit Virtual Hard Disk Wizard.</summary>
    public async Task EditVhdAsync(EditVhdOperation operation, CancellationToken cancellationToken = default)
    {
        // `Mode` of `CompactVirtualHardDisk`: read the whole disk for zeros, or only drop what the disk knows to be free.
        const ushort Full = 0;
        const ushort Quick = 1;

        ArgumentNullException.ThrowIfNull(operation);
        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        string method;
        (string Name, object? Value)[] arguments;
        switch (operation)
        {
            case EditVhdOperation.Compact compact:
                method = "CompactVirtualHardDisk";
                arguments = [("Path", compact.Path.Trim()), ("Mode", compact.Format == VhdFormat.Vhd ? Full : Quick)];
                break;
            case EditVhdOperation.Resize resize:
                method = "ResizeVirtualHardDisk";
                arguments = [("Path", resize.Path.Trim()), ("MaxInternalSize", resize.NewSizeBytes)];
                break;
            case EditVhdOperation.Convert convert:
                await ConvertVhdAsync(
                    service,
                    convert.SourcePath,
                    convert.DestinationPath,
                    convert.Format,
                    convert.DiskType,
                    convert.ParentPath,
                    cancellationToken).ConfigureAwait(false);
                return;
            case EditVhdOperation.MergeToParent merge:
                method = "MergeVirtualHardDisk";
                arguments = [("SourcePath", merge.Path.Trim()), ("DestinationPath", merge.ParentPath.Trim())];
                break;
            case EditVhdOperation.Reconnect reconnect:
                RequireStorageText(reconnect.ParentPath, "Enter the path of the parent disk.");
                method = "SetParentVirtualHardDisk";
                arguments =
                [
                    ("ChildPath", reconnect.Path.Trim()),
                    ("ParentPath", reconnect.ParentPath.Trim()),
                    ("IgnoreIDMismatch", reconnect.IgnoresMismatch),
                ];
                break;
            default:
                throw new ArgumentException(
                    string.Create(CultureInfo.InvariantCulture, $"Unknown operation {operation}."), nameof(operation));
        }

        await RunJobAsync(service, method, arguments, cancellationToken).ConfigureAwait(false);
    }

    private static void RequireStorageText(string? path, string message)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw HvException.InvalidInput(message);
        }
    }
}
