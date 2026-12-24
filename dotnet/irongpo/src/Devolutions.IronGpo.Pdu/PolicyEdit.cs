using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>
/// A policy with changes that are not written yet. <see cref="ToPlan"/> says what writing them will do.
/// <para>
/// The settings that are known here bring the entry of their extension with them, without which a computer does not look at them.
/// For other files, see <see cref="Extensions"/>.
/// </para>
/// </summary>
public sealed class PolicyEdit
{
    private readonly string _name;
    private readonly string _folder;
    private readonly IReadOnlyList<(string Name, byte[] Value)> _attributes;
    private readonly PolicyFiles _before;
    private readonly GptIni _gptIni;
    private GpoExtensions _machine;
    private GpoExtensions _user;
    private readonly List<PolicyFile> _files;

    /// <summary>Takes a policy as it is in both places.</summary>
    /// <param name="distinguishedName">Of the object.</param>
    /// <param name="folder">Where the files are, below the share.</param>
    /// <param name="attributes">Of the object, all of them.</param>
    /// <param name="files">All that are in the folder.</param>
    /// <exception cref="WireFormatException">Something cannot be read, or there is no <c>gpt.ini</c>.</exception>
    public PolicyEdit(
        string distinguishedName,
        string folder,
        IReadOnlyList<(string Name, byte[] Value)> attributes,
        PolicyFiles files)
    {
        var container = GroupPolicyContainer.FromAttributes(distinguishedName, attributes);
        _gptIni = files.GptIni
            ?? throw new WireFormatException("The policy has no gpt.ini, and needs a repair first.");
        (_name, _folder, _attributes, _before) = (distinguishedName, folder, attributes, files);
        (_machine, _user, _files) = (container.MachineExtensions, container.UserExtensions, [.. files.Files]);
        Versions = new GpoVersions(container.Version, _gptIni.Version);
    }

    /// <summary>The files with the changes.</summary>
    public PolicyFiles Files => new([.. _files], _before.Folders);

    /// <summary>Before the change.</summary>
    public GpoVersions Versions { get; }

    /// <summary>The extensions that a computer calls for one side. They can be changed.</summary>
    /// <exception cref="ArgumentException">That is not one side.</exception>
    public GpoExtensions Extensions(PolicySides side) => side switch
    {
        PolicySides.Machine => _machine,
        PolicySides.User => _user,
        _ => throw new ArgumentException("One side is needed.", nameof(side)),
    };

    /// <summary>
    /// Writes a file below <c>Machine</c> or <c>User</c>, or deletes it. Those that are known here have methods of their own.
    /// </summary>
    /// <param name="path">Below the folder of the policy.</param>
    /// <param name="data">Null to delete it.</param>
    /// <exception cref="ArgumentException">The path is of no side.</exception>
    public void SetFile(string path, byte[]? data)
    {
        if (GpoPath.Names(path) is not { } names || SideOf(path = string.Join('\\', names)) == PolicySides.None)
        {
            throw new ArgumentException($"'{path}' is no path of a side of a policy.", nameof(path));
        }

        Set(path, data);
    }

    /// <summary>The administrative templates. A policy without entries deletes the file.</summary>
    public void SetRegistry(PolicySides side, RegistryPolicy? policy)
    {
        var data = policy is { Entries.Count: > 0 } ? policy.ToBytes() : null;
        Set(PolicyFiles.Path(side, GpoFiles.RegistryPolicy), data);
        SetExtension(
            side,
            ExtensionIds.Registry,
            side == PolicySides.Machine ? ExtensionIds.RegistryMachineTool : ExtensionIds.RegistryUserTool,
            data is not null);
    }

    /// <summary>The security settings, or null to delete them.</summary>
    public void SetSecurityTemplate(SecurityTemplate? template)
    {
        Set(PolicyFiles.Path(PolicySides.Machine, GpoFiles.SecurityTemplate), template?.ToBytes());
        SetExtension(PolicySides.Machine, ExtensionIds.Security, ExtensionIds.SecurityTool, template is not null);
    }

    /// <summary>
    /// The list of scripts, or null to delete it. The scripts themselves are files: see <see cref="SetFile"/>.
    /// </summary>
    public void SetScripts(PolicySides side, PolicyScripts? scripts) => SetScripts(side, GpoFiles.Scripts, scripts);

    /// <summary>The list of PowerShell scripts, or null to delete it.</summary>
    public void SetPowerShellScripts(PolicySides side, PolicyScripts? scripts) =>
        SetScripts(side, GpoFiles.PowerShellScripts, scripts);

    /// <summary>
    /// Writes the changes: first the versions and the extensions in the directory, then the files, and <c>gpt.ini</c> last.
    /// Without changes, there are no steps.
    /// </summary>
    public PolicyPlan ToPlan() => ToPlan([]);

    /// <summary>
    /// Puts the settings of a backup in place of all settings of this policy, with which halves are enabled, the WMI filter, and
    /// the permissions. The name and the links stay. Changes that were made to this edit before are lost.
    /// </summary>
    /// <param name="domain">The DNS name of the domain of this policy.</param>
    /// <exception cref="ArgumentException">The map cannot be used, or this policy has no identifier.</exception>
    /// <exception cref="WireFormatException">Something in the backup cannot be read.</exception>
    public PolicyPlan ToRestorePlan(PolicyBackup backup, string domain, PolicyRestoreOptions options)
    {
        var now = GroupPolicyContainer.FromAttributes(_name, _attributes);
        var id = now.Id ?? throw new ArgumentException("The policy has no identifier.");
        var mapped = PolicyRestore.Map(backup, domain, id, options, now.SecurityDescriptor);
        foreach (var file in _files.Where(file => !IsGptIni(file) && mapped.Files[file.Path] is null).ToList())
        {
            _files.Remove(file);
        }

        foreach (var file in mapped.Files.Files)
        {
            Set(file.Path, file.Data);
        }

        var container = backup.ToContainer();
        (_machine, _user) = (container.MachineExtensions, container.UserExtensions);
        var changes = new List<AttributeChange>();
        if (now.Flags != container.Flags)
        {
            Add("flags", PolicyPlan.Signed((uint)container.Flags));
        }

        if ((now.WmiFilter?.ToString() ?? "") != mapped.WmiFilter)
        {
            Add("gPCWQLFilter", mapped.WmiFilter);
        }

        var plan = ToPlan(changes);
        var steps = plan.Steps.ToList();
        if (now.SecurityDescriptor is { } from
            && mapped.SecurityDescriptor is { } to
            && !PolicyPermissions.Parse(from).IsSameAs(PolicyPermissions.Parse(to)))
        {
            // After the versions, which show an interruption, and before the files, which inherit the permissions.
            steps.InsertRange(
                steps.FirstOrDefault() is PolicyStep.ModifyObject ? 1 : 0,
                [new PolicyStep.SetSecurity(_name, from, to, "all accounts"), new PolicyStep.SecureFolder(_folder, _name)]);
        }

        return new PolicyPlan(steps, [.. plan.Warnings, .. mapped.Warnings]);

        void Add(string name, string value)
        {
            if (AttributeChange.Create(_attributes, name, value) is { } change)
            {
                changes.Add(change);
            }
        }
    }

    private static bool IsGptIni(PolicyFile file) => FileText.Same(file.Path, GpoFiles.GptIni);

    /// <param name="changes">Of other attributes. They raise no version.</param>
    private PolicyPlan ToPlan(List<AttributeChange> changes)
    {
        var sides = PolicySides.None;
        var before = GroupPolicyContainer.FromAttributes(_name, _attributes);
        foreach (var (name, side) in ((string, PolicySides)[])
            [("gPCMachineExtensionNames", PolicySides.Machine), ("gPCUserExtensionNames", PolicySides.User)])
        {
            var text = Extensions(side).ToString();

            // Windows leaves a space of an empty list.
            if ((text.Length != 0 || before.Extensions(side).List.Count != 0)
                && AttributeChange.Create(_attributes, name, text) is { } change)
            {
                changes.Add(change);
                sides |= side;
            }
        }

        var writes = new FolderSteps(_folder, _before.Folders);
        foreach (var file in _files.Where(file => _before[file.Path] is not { } old || !old.AsSpan().SequenceEqual(file.Data)))
        {
            writes.AddFile(file.Path, file.Data);
            sides |= SideOf(file.Path);
        }

        foreach (var file in _before.Files.Where(file => IndexOf(file.Path) < 0))
        {
            writes.Steps.Add(new PolicyStep.DeleteFile($@"{_folder}\{file.Path}"));
            sides |= SideOf(file.Path);
        }

        if (sides == PolicySides.None)
        {
            // Files of no side, such as a comment on the policy, have no version.
            return new PolicyPlan(
                changes.Count == 0 ? writes.Steps : [new PolicyStep.ModifyObject(_name, changes), .. writes.Steps], []);
        }

        var versions = Versions.Raise(sides);
        AddVersion(changes, versions.Directory.To);
        var left = Versions.Apart & ~sides;
        return new PolicyPlan(
            [new PolicyStep.ModifyObject(_name, changes), .. writes.Steps, WriteGptIni(versions.Sysvol.To)],
            left == PolicySides.None ? [] : [new PolicyWarning.Apart(left)]);
    }

    /// <summary>
    /// Brings the versions together after an interrupted change. See <see cref="GpoVersions.Repair"/>.
    /// </summary>
    public PolicyPlan ToRepairPlan()
    {
        if (Versions.Apart == PolicySides.None)
        {
            return PolicyPlan.Empty;
        }

        var versions = Versions.Repair();
        var changes = new List<AttributeChange>();
        AddVersion(changes, versions.Directory.To);
        return new PolicyPlan(
            [new PolicyStep.ModifyObject(_name, changes), WriteGptIni(versions.Sysvol.To)],
            [new PolicyWarning.FilesMayBeOld(), new PolicyWarning.MayBeOnItsWay()]);
    }

    private static PolicySides SideOf(string path) =>
        path.StartsWith(@"Machine\", StringComparison.OrdinalIgnoreCase) ? PolicySides.Machine
        : path.StartsWith(@"User\", StringComparison.OrdinalIgnoreCase) ? PolicySides.User
        : PolicySides.None;

    private int IndexOf(string path) => _files.FindIndex(file => FileText.Same(file.Path, path));

    private void Set(string path, byte[]? data)
    {
        // Under the name that the file has.
        var index = IndexOf(path);
        if (index >= 0)
        {
            path = _files[index].Path;
            _files.RemoveAt(index);
        }

        if (data is not null)
        {
            _files.Insert(index >= 0 ? index : _files.Count, new PolicyFile(path, data));
        }
    }

    private void SetScripts(PolicySides side, string path, PolicyScripts? scripts)
    {
        Set(PolicyFiles.Path(side, path), scripts?.ToBytes());
        SetExtension(
            side,
            ExtensionIds.Scripts,
            side == PolicySides.Machine ? ExtensionIds.ScriptsMachineTool : ExtensionIds.ScriptsUserTool,
            IndexOf(PolicyFiles.Path(side, GpoFiles.Scripts)) >= 0
                || IndexOf(PolicyFiles.Path(side, GpoFiles.PowerShellScripts)) >= 0);
    }

    private void SetExtension(PolicySides side, Guid id, Guid tool, bool isThere)
    {
        if (isThere)
        {
            Extensions(side).Add(id, tool);
        }
        else
        {
            Extensions(side).Remove(id);
        }
    }

    private void AddVersion(List<AttributeChange> changes, GpoVersion version)
    {
        if (AttributeChange.Create(_attributes, "versionNumber", version.ToAttribute()) is { } change)
        {
            changes.Add(change);
        }
    }

    private PolicyStep.WriteFile WriteGptIni(GpoVersion version)
    {
        var name = _before.Files.First(file => FileText.Same(file.Path, GpoFiles.GptIni)).Path;
        var ini = GptIni.Parse(_gptIni.ToBytes());
        ini.Version = version;
        return new PolicyStep.WriteFile($@"{_folder}\{name}", ini.ToBytes());
    }
}
