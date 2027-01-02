using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.Dialogs;

// What stops a host from taking a virtual machine, and the controls to solve it. The Import and Move wizards show it.

/// <summary>The pages of planned virtual machines: <c>dialogs/planned.rs</c>.</summary>
internal static class Planned
{
    private const string ProcessorPool = "Microsoft:Hyper-V:Processor";
    private const string MemoryPool = "Microsoft:Hyper-V:Memory";
    private const string FibreChannelPool = "Microsoft:Hyper-V:FibreChannel Connection";

    /// <summary>Why the answers cannot be used yet.</summary>
    public static string? AnswersProblem(IReadOnlyList<PlannedProblem> problems, VmSettingsHost host)
    {
        foreach (var problem in problems)
        {
            if (problem.Problem(host) is { } text)
            {
                return $"{problem.Title}: {text}";
            }
        }

        return null;
    }

    /// <summary>A page with every problem and the controls to solve it. <paramref name="of"/> gives the problems of a draft.</summary>
    public static void ShowProblems<D>(Form<D> form, IReadOnlyList<PlannedProblem> problems, VmSettingsHost host, Func<D, List<PlannedProblem>> of)
        where D : class
    {
        var server = host.Name.Length == 0 ? "The server" : host.Name;
        form.Note($"{server} cannot run the virtual machine as it is. Choose what to do about each problem.");
        for (var index = 0; index < problems.Count; index++)
        {
            var problem = problems[index];
            var title = problem.Owner.Length == 0 ? problem.Title : $"{problem.Title} \u2014 {problem.Owner}";
            form.Heading(title);
            foreach (var message in problem.Messages)
            {
                form.Warning(message);
            }

            ShowFix(form, problem.Fix, host, new Answer<D>(of, index));
        }
    }

    /// <summary>The answer to a problem, in the draft.</summary>
    private readonly record struct Answer<D>(Func<D, List<PlannedProblem>> Of, int Index)
    {
        public void Edit(D draft, Func<Fix, Fix> edit)
        {
            var problems = Of(draft);
            if (Index < problems.Count)
            {
                problems[Index] = problems[Index] with { Fix = edit(problems[Index].Fix) };
            }
        }
    }

    private static void ShowFix<D>(Form<D> form, Fix fix, VmSettingsHost host, Answer<D> answer)
        where D : class
    {
        switch (fix)
        {
            case Fix.DiscardSavedState discard:
                form.Check("Discard the saved state", discard.IsAccepted, (draft, value) =>
                    answer.Edit(draft, fix => fix is Fix.DiscardSavedState ? new Fix.DiscardSavedState(value) : fix));
                form.Note("What was in memory is lost, as when a computer loses power.");
                break;
            case Fix.Groups groups:
                form.Check($"Leave the groups that this server does not have ({groups.Ids.Count})", groups.IsAccepted, (draft, value) =>
                    answer.Edit(draft, fix => fix is Fix.Groups current ? current with { IsAccepted = value } : fix));
                break;
            case Fix.Checkpoints checkpoints:
                RemoveChoice(form, "Look for them in a folder", "Remove them", checkpoints.Removes, answer);
                if (!checkpoints.Removes)
                {
                    form.Path("Folder of the checkpoints:", checkpoints.Folder, PathKind.Folder, (draft, value) =>
                        answer.Edit(draft, fix => fix is Fix.Checkpoints current ? current with { Folder = value } : fix));
                }

                break;
            case Fix.Disk disk:
                RemoveChoice(form, "Use this file", "Remove the disk", disk.Removes, answer);
                if (!disk.Removes)
                {
                    form.Path("Virtual hard disk:", disk.File, PathKind.VhdFiles, (draft, value) =>
                        answer.Edit(draft, fix => fix is Fix.Disk current ? current with { File = value } : fix));
                    ShowPool(form, host, VmSettingsHost.DiskPool, disk.Pool, answer);
                }

                break;
            case Fix.FibreChannel fibreChannel:
                RemoveChoice(form, "Connect it", "Remove the adapter", fibreChannel.Removes, answer);
                if (!fibreChannel.Removes)
                {
                    ShowPool(form, host, FibreChannelPool, fibreChannel.Pool, answer);
                }

                break;
            case Fix.Processors processors:
                {
                    var most = (ulong)Math.Max(host.LogicalProcessors, 1);
                    form.Number("Virtual processors:", Math.Clamp(processors.Count, 1UL, most), 1, most, (draft, value) =>
                        answer.Edit(draft, fix => fix is Fix.Processors current ? current with { Count = (uint)Math.Min(value, uint.MaxValue) } : fix));
                    ShowPool(form, host, ProcessorPool, processors.Pool, answer);
                    break;
                }

            case Fix.Memory memory:
                ShowMemory(form, memory.Settings, host, answer);
                ShowPool(form, host, MemoryPool, memory.Pool, answer);
                break;
            case Fix.Network network:
                // One excludes the other.
                if (network.Pool.Length == 0)
                {
                    ShowSwitches(form, host, network.Switch, answer);
                }

                if (network.Switch.Length == 0)
                {
                    ShowPool(form, host, VmSettingsHost.NetworkPool, network.Pool, answer);
                }

                break;
            case Fix.Folders folders:
                ShowFolders(form, folders.Value, (draft, edit) =>
                    answer.Edit(draft, fix => fix is Fix.Folders current ? new Fix.Folders(edit(current.Value)) : fix));
                break;
            default:
                form.Note("This cannot be solved here. Solve it on the servers, then try again.");
                break;
        }
    }

    private static void RemoveChoice<D>(Form<D> form, string keep, string remove, bool removes, Answer<D> answer)
        where D : class =>
        form.Choices([(false, keep), (true, remove)], removes, (draft, value) =>
            answer.Edit(draft, fix => fix switch
            {
                Fix.Checkpoints current => current with { Removes = value },
                Fix.Disk current => current with { Removes = value },
                Fix.FibreChannel current => current with { Removes = value },
                _ => fix,
            }));

    private static void ShowPool<D>(Form<D> form, VmSettingsHost host, string kind, string current, Answer<D> answer)
        where D : class =>
        PoolList(form, host.PoolsOf(kind), current, (form, value) =>
            form.Change(draft => answer.Edit(draft, fix => fix switch
            {
                Fix.Disk disk => disk with { Pool = value },
                Fix.Processors processors => processors with { Pool = value },
                Fix.Memory memory => memory with { Pool = value },
                Fix.Network network => network with { Pool = value },
                Fix.FibreChannel fibreChannel => fibreChannel with { Pool = value },
                _ => fix,
            })));

    private static void ShowSwitches<D>(Form<D> form, VmSettingsHost host, string current, Answer<D> answer)
        where D : class
    {
        List<string> names = ["Not connected", .. host.Switches.Select(item => item.Name)];
        List<string> ids = [.. host.Switches.Select(item => item.Id)];
        var position = ids.IndexOf(current);
        form.Select("Virtual switch:", names, position < 0 ? 0 : position + 1, (form, index) =>
        {
            var chosen = index >= 1 && index - 1 < ids.Count ? ids[index - 1] : "";
            form.Change(draft => answer.Edit(draft, fix => fix is Fix.Network network ? network with { Switch = chosen } : fix));
        });
    }

    private static void ShowMemory<D>(Form<D> form, MemorySettings settings, VmSettingsHost host, Answer<D> answer)
        where D : class
    {
        void Edit(D draft, Action<MemorySettings> edit) =>
            answer.Edit(draft, fix =>
            {
                if (fix is not Fix.Memory memory)
                {
                    return fix;
                }

                // The settings are mutable: change a copy, not those of the page.
                var changed = memory.Settings with { };
                edit(changed);
                return memory with { Settings = changed };
            });

        var (least, most) = host.MemoryRangeMb;
        most = Math.Max(most, least);
        form.Number("Startup memory (MB):", settings.StartupMb, least, most, (draft, value) => Edit(draft, memory => memory.StartupMb = value));
        form.Toggle("Dynamic memory", settings.IsDynamic, (draft, value) => Edit(draft, memory => memory.IsDynamic = value));
        if (settings.IsDynamic)
        {
            form.Number("Minimum memory (MB):", settings.MinimumMb, least, most, (draft, value) => Edit(draft, memory => memory.MinimumMb = value));
            form.Number("Maximum memory (MB):", settings.MaximumMb, least, most, (draft, value) => Edit(draft, memory => memory.MaximumMb = value));
        }
    }

    /// <summary>The folders of a virtual machine, except that of its disks. <paramref name="edit"/> changes those of a draft.</summary>
    public static void ShowFolders<D>(Form<D> form, VmFolders folders, Action<D, Func<VmFolders, VmFolders>> edit)
        where D : class
    {
        form.Path("Configuration:", folders.Configuration, PathKind.Folder, (draft, value) =>
            edit(draft, folders => folders with { Configuration = value }));
        form.Path("Checkpoints:", folders.Checkpoints, PathKind.Folder, (draft, value) =>
            edit(draft, folders => folders with { Checkpoints = value }));
        form.Path("Smart paging file:", folders.SmartPaging, PathKind.Folder, (draft, value) =>
            edit(draft, folders => folders with { SmartPaging = value }));
    }

    /// <summary>The resource pools of a kind, with "None" for none: <c>vm_settings/storage.rs</c> <c>pool_list</c>.</summary>
    public static void PoolList<D>(Form<D> form, IReadOnlyList<string> pools, string current, Action<Form<D>, string> set)
        where D : class
    {
        if (pools.Count == 0 && current.Length == 0)
        {
            return;
        }

        List<string> all = ["", .. pools];
        if (!all.Contains(current))
        {
            all.Add(current);
        }

        var names = all.Select(pool => pool.Length == 0 ? "None" : pool).ToList();
        var selected = all.IndexOf(current);
        form.Select("Resource pool:", names, selected < 0 ? null : selected, (form, index) =>
        {
            if (index < all.Count)
            {
                set(form, all[index]);
            }
        });
    }
}
