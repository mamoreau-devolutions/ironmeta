using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

// Exporting and importing virtual machines: the Rust client/import.rs.
//
// An import first makes a planned virtual machine, which the host keeps apart: its folders, checkpoints and disks are
// settled there (see Planned.cs), and it becomes a real one at the end.
public sealed partial class HyperVClient
{
    /// <summary><c>CopySnapshotConfiguration</c> of an export: all the checkpoints.</summary>
    private const byte AllCheckpoints = 0;

    /// <summary><c>CopySnapshotConfiguration</c> of an export: no checkpoint.</summary>
    private const byte NoCheckpoint = 1;

    /// <summary><c>CopySnapshotConfiguration</c> of an export: one checkpoint.</summary>
    private const byte OneCheckpoint = 2;

    /// <summary>Export a virtual machine, or one of its checkpoints, to a folder of the host.</summary>
    public async Task ExportVmAsync(ExportSpec spec, Follower follower, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentNullException.ThrowIfNull(follower);
        var folder = spec.Folder.Trim();
        if (folder.Length == 0)
        {
            throw HvException.InvalidInput("Enter the folder of the export.");
        }

        var vm = await RequireVmAsync(spec.VmId, cancellationToken).ConfigureAwait(false);
        var settings = new List<(string Name, object? Value)>
        {
            ("CopyVmRuntimeInformation", true),
            ("CopyVmStorage", true),
            ("CreateVmExportSubdirectory", spec.Content is not ExportContent.MachineOnlyContent),
        };
        switch (spec.Content)
        {
            case ExportContent.CheckpointContent { Id: var id }:
                var checkpoint = await FindCheckpointAsync(spec.VmId, id, cancellationToken).ConfigureAwait(false);
                var row = await _wmi.GetAsync(checkpoint.Path, cancellationToken).ConfigureAwait(false);
                settings.Add(("CopySnapshotConfiguration", OneCheckpoint));
                settings.Add(("SnapshotVirtualSystem", FullObjectPath(row) ?? checkpoint.Path));
                break;
            case ExportContent.MachineOnlyContent:
                settings.Add(("CopySnapshotConfiguration", NoCheckpoint));
                break;
            default:
                settings.Add(("CopySnapshotConfiguration", AllCheckpoints));
                break;
        }

        var xml = await _wmi.ToCimXmlAsync("Msvm_VirtualSystemExportSettingData", settings, cancellationToken)
            .ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var job = await FollowJobAsync(
            service,
            "ExportSystemDefinition",
            [("ComputerSystem", vm.Path), ("ExportDirectory", folder), ("ExportSettingData", xml)],
            "Exporting",
            follower,
            cancellationToken).ConfigureAwait(false);
        job.IntoResult();
    }

    /// <summary>The virtual machines that were exported to a folder. <paramref name="path"/> can also name one definition file.</summary>
    public async Task<IReadOnlyList<VmDefinition>> FindVmDefinitionsAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        path = path.Trim();
        var name = HostPaths.HostFileName(path);
        var dot = name.LastIndexOf('.');
        if (dot >= 0 && IsDefinition(name[(dot + 1)..]))
        {
            return await ReadDefinitionsAsync([path], cancellationToken).ConfigureAwait(false);
        }

        Exception? error = null;
        foreach (var folder in (string[])[path, HostPaths.HostJoin(path, ImportConstants.DefinitionsFolder)])
        {
            IReadOnlyList<HostFile> entries;
            try
            {
                entries = await ListFolderAsync(folder, ImportConstants.DefinitionExtensions, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                error ??= e;
                continue;
            }

            List<string> files = [.. entries.Where(entry => !entry.IsFolder).Select(entry => entry.Path)];
            if (files.Count == 0)
            {
                continue;
            }

            var found = await ReadDefinitionsAsync(files, cancellationToken).ConfigureAwait(false);
            if (found.Count != 0)
            {
                return found;
            }
        }

        if (error is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(error);
        }

        return [];
    }

    private async Task<List<VmDefinition>> ReadDefinitionsAsync(IReadOnlyList<string> files, CancellationToken cancellationToken)
    {
        try
        {
            return await DefinitionSummariesAsync(files, cancellationToken).ConfigureAwait(false);
        }
        catch (HvException e) when (e.Kind == HvErrorKind.OperationFailed && e.Code == DefinitionSkipped && files.Count > 1)
        {
            // One file that is not a virtual machine fails them all.
        }

        var found = new List<VmDefinition>();
        foreach (var file in files)
        {
            try
            {
                found.AddRange(await DefinitionSummariesAsync([file], cancellationToken).ConfigureAwait(false));
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Log.Warn($"Not the definition of a virtual machine: {file}", e);
            }
        }

        return found;
    }

    private async Task<List<VmDefinition>> DefinitionSummariesAsync(IReadOnlyList<string> files, CancellationToken cancellationToken)
    {
        const string method = "GetDefinitionFileSummaryInformation";

        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var output = await _wmi.InvokeAsync(service, method, [("DefinitionFiles", files.ToArray())], cancellationToken)
            .ConfigureAwait(false);
        CheckReturn(output, method);

        // They come in the order of the files.
        return
        [
            .. files.Zip(output.GetArray<WmiRow>("SummaryInformation")).Select(pair => new VmDefinition
            {
                Path = pair.First,
                Name = pair.Second.Text("ElementName"),
                Created = Format.FormatDmtfDateTime(pair.Second.Text("CreationTime")),
            }),
        ];
    }

    /// <summary>
    /// Make a planned virtual machine from a definition. It stays until <see cref="RealizeImportAsync"/> or
    /// <see cref="DiscardPlannedVmAsync"/>.
    /// </summary>
    public async Task<PlannedVm> PlanImportAsync(string definition, ImportKind kind, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        definition = definition.Trim();
        if (kind != ImportKind.Copy)
        {
            // One that an import without end left would be in the way.
            await DiscardPlannedVmAsync(VmDefinition.OriginalId(definition), cancellationToken).ConfigureAwait(false);
        }

        var checkpoints = VmDefinition.CheckpointsFolder(definition) ?? "";
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var output = await RunJobAsync(
            service,
            "ImportSystemDefinition",
            [
                ("SystemDefinitionFile", definition),
                ("SnapshotFolder", checkpoints),
                ("GenerateNewSystemIdentifier", kind == ImportKind.Copy),
            ],
            cancellationToken).ConfigureAwait(false);
        var id = (output.GetReference("ImportedSystem") is { } system ? ExtractGuid(system) : null)?.ToUpperInvariant()
            ?? throw HvException.OperationFailed(
                "ImportSystemDefinition", 0, "Hyper-V does not tell which virtual machine it prepared.");
        var folder = kind == ImportKind.InPlace
            ? VmDefinition.ExportFolder(definition)
            : (await HostSettingsAsync(cancellationToken).ConfigureAwait(false)).DefaultVmPath;
        try
        {
            await SetPlannedFoldersAsync(id, VmFolders.InOne(folder), cancellationToken).ConfigureAwait(false);
            return await PlannedVmAsync(id, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            try
            {
                await DiscardPlannedVmAsync(id, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                Log.Warn("Cannot drop the planned virtual machine", e);
            }

            throw;
        }
    }

    /// <summary>
    /// Settle which files the disks of a planned virtual machine get. They are looked for in <paramref name="source"/>, then,
    /// with <paramref name="fallsBack"/>, where the virtual machine had them; with a <paramref name="destination"/> they are
    /// copied there.
    /// </summary>
    public async Task<DiskPlan> PlanDisksAsync(
        string vmId, string source, string? destination, bool fallsBack, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        var links = new List<DiskLink>();
        var copies = new List<DiskCopy>();
        var missing = new List<string>();

        // What was found for each file name or path, as checkpoints share their parents.
        var known = new Dictionary<string, (string File, string Target)>(StringComparer.Ordinal);
        foreach (var disk in await PlannedDisksAsync(vmId, cancellationToken).ConfigureAwait(false))
        {
            if (FirstStringInArray(disk, "HostResource") is not { Length: > 0 } original)
            {
                continue;
            }

            var isShared = RowBool(disk, "PersistentReservationsSupported");
            if (isShared)
            {
                continue;
            }

            var found = await PlanDiskAsync(original, source, destination, fallsBack, copies, known, cancellationToken)
                .ConfigureAwait(false);
            if (found is { } hit)
            {
                links.Add(new DiskLink(RowPath(disk), hit.File, hit.Target));
            }
            else
            {
                missing.Add(original);
            }
        }

        return new DiskPlan { Links = links, Copies = copies, Missing = missing };
    }

    /// <summary>Find a disk and the disks that it depends on, and add the copies that they need, parents first.</summary>
    private async Task<(string File, string Target)?> PlanDiskAsync(
        string original,
        string source,
        string? destination,
        bool fallsBack,
        List<DiskCopy> copies,
        Dictionary<string, (string File, string Target)> known,
        CancellationToken cancellationToken)
    {
        var chain = new List<(string Key, string File)>();
        (string File, string Target)? sharedParent = null;
        var wanted = original;
        var folder = source.Trim();
        while (true)
        {
            var key = wanted.ToLowerInvariant();
            if (known.TryGetValue(key, out var knownDisk))
            {
                sharedParent = knownDisk;
                break;
            }

            var places = new List<string>();
            if (folder.Length != 0)
            {
                places.Add(HostPaths.HostJoin(folder, HostPaths.HostFileName(wanted)));
            }

            // A parent can always be where its child says that it is.
            if ((fallsBack || chain.Count != 0) && !places.Any(place => place.Equals(wanted, StringComparison.OrdinalIgnoreCase)))
            {
                places.Add(wanted);
            }

            (string File, string? Parent)? found = null;
            foreach (var place in places)
            {
                if (await DiskParentAsync(place, cancellationToken).ConfigureAwait(false) is { } parentOf)
                {
                    found = (place, parentOf.Parent);
                    break;
                }
            }

            if (found is not { } hit)
            {
                if (chain.Count == 0)
                {
                    return null;
                }

                // The host tells about a parent that is missing when it checks the virtual machine.
                break;
            }

            var (file, parent) = hit;
            folder = HostPaths.HostParentFolder(file) ?? "";
            chain.Add((key, file));

            // A file that is its own ancestor would never end.
            if (parent is not null && chain.All(link => link.Key != parent.ToLowerInvariant()))
            {
                wanted = parent;
            }
            else
            {
                break;
            }
        }

        var parentTarget = sharedParent?.Target;
        (string File, string Target)? last = null;
        for (var index = chain.Count - 1; index >= 0; index--)
        {
            var (key, file) = chain[index];
            var target = destination is null ? file : HostPaths.HostJoin(destination, HostPaths.HostFileName(file));

            // A disk can be found under the name that the checkpoints have and under the one that a child has.
            var isPlanned = copies.Any(copy => copy.Source.Equals(file, StringComparison.OrdinalIgnoreCase));
            if (!isPlanned && !target.Equals(file, StringComparison.OrdinalIgnoreCase))
            {
                copies.Add(new DiskCopy(file, target, parentTarget));
            }

            parentTarget = target;
            known[file.ToLowerInvariant()] = (file, target);
            known[key] = (file, target);
            last = (file, target);
        }

        return last ?? (known.TryGetValue(original.ToLowerInvariant(), out var disk) ? disk : null);
    }

    /// <summary>The parent of a virtual hard disk, in a box; null when there is no such file.</summary>
    private async Task<DiskParent?> DiskParentAsync(string path, CancellationToken cancellationToken)
    {
        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        var output = await _wmi.InvokeAsync(service, "GetVirtualHardDiskSettingData", [("Path", path)], cancellationToken)
            .ConfigureAwait(false);
        if (output.ReturnValue() != 0)
        {
            // A disk whose parent is missing is not readable either.
            bool isThere;
            try
            {
                isThere = await FileExistsAsync(path, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                isThere = false;
            }

            return isThere ? new DiskParent(null) : null;
        }

        var parent = ExtractCimXmlProp(output.Text("SettingData"), "ParentPath");
        return new DiskParent(string.IsNullOrEmpty(parent) ? null : parent);
    }

    /// <summary>Point the disks of a planned virtual machine to the files that were found, or to their copies.</summary>
    public async Task LinkDisksAsync(DiskPlan plan, bool toCopies, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        foreach (var link in plan.Links)
        {
            var file = toCopies ? link.Destination : link.Source;
            var row = await _wmi.GetAsync(link.Device, cancellationToken).ConfigureAwait(false);
            var current = FirstStringInArray(row, "HostResource") ?? "";
            if (current.Equals(file, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            await ModifyDeviceAsync(service, link.Device, [("HostResource", new[] { file })], cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Copy the disks and make the planned virtual machine a real one. After a failure, or when it is cancelled, the copies
    /// are deleted and the planned virtual machine is as before.
    /// </summary>
    public async Task RealizeImportAsync(string vmId, DiskPlan plan, Follower follower, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(follower);
        if (plan.Conflict() is { } conflict)
        {
            throw HvException.InvalidInput(
                $"Two disks have the name {HostPaths.HostFileName(conflict.Source)}. Import them from different folders.");
        }

        foreach (var copy in plan.Copies)
        {
            if (await FileExistsAsync(copy.Destination, cancellationToken).ConfigureAwait(false))
            {
                throw HvException.InvalidInput($"{copy.Destination} already exists. Choose another folder for the disks.");
            }
        }

        var copied = new List<string>();
        try
        {
            await CopyAndRealizeAsync(vmId, plan, copied, follower, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            foreach (var file in copied)
            {
                try
                {
                    await DeleteHostFileAsync(file, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    Log.Warn($"Cannot delete the copy of a disk: {file}", e);
                }
            }

            if (plan.Copies.Count != 0)
            {
                try
                {
                    await LinkDisksAsync(plan, false, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    Log.Warn("Cannot point the planned virtual machine back to its disks", e);
                }
            }

            throw;
        }
    }

    private async Task CopyAndRealizeAsync(
        string vmId, DiskPlan plan, List<string> copied, Follower follower, CancellationToken cancellationToken)
    {
        var count = plan.Copies.Count;
        for (var index = 0; index < count; index++)
        {
            var copy = plan.Copies[index];
            var label = $"Copying {HostPaths.HostFileName(copy.Source)} ({index + 1} of {count})";

            // Something may be there even when the copy fails.
            copied.Add(copy.Destination);
            await CopyLargeFileAsync(copy.Source, copy.Destination, label, follower, cancellationToken).ConfigureAwait(false);
        }

        foreach (var copy in plan.Copies)
        {
            if (copy.Parent is not { } parent)
            {
                continue;
            }

            var current = (await DiskParentAsync(copy.Destination, cancellationToken).ConfigureAwait(false))?.Parent;
            if (current is null || !current.Equals(parent, StringComparison.OrdinalIgnoreCase))
            {
                await EditVhdAsync(new EditVhdOperation.Reconnect(copy.Destination, parent, false), cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        if (plan.Copies.Count != 0)
        {
            await LinkDisksAsync(plan, true, cancellationToken).ConfigureAwait(false);
        }

        await RealizePlannedVmAsync(vmId, follower, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The virtual hard disks of a planned virtual machine and of its checkpoints.</summary>
    private async Task<List<WmiRow>> PlannedDisksAsync(string vmId, CancellationToken cancellationToken)
    {
        var disks = new List<WmiRow>();
        foreach (var settings in await PlannedSettingsAsync(vmId, cancellationToken).ConfigureAwait(false))
        {
            var id = settings.Text("InstanceID");
            var query =
                $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE '{id}%' AND ResourceSubType='Microsoft:Hyper-V:Virtual Hard Disk'";
            disks.AddRange(await QueryAsync(query, cancellationToken).ConfigureAwait(false));
        }

        return disks;
    }

    private static bool IsDefinition(string extension) =>
        ImportConstants.DefinitionExtensions.Any(known => extension.Equals(known, StringComparison.OrdinalIgnoreCase));

    /// <summary>A disk that exists, with its parent if it has one: the inner option of the Rust.</summary>
    private sealed record DiskParent(string? Parent);
}
