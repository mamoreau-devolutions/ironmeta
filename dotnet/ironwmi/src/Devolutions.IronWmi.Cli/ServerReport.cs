using System.Globalization;
using System.Text;

namespace Devolutions.IronWmi.Cli;

/// <summary>A list of objects of one kind.</summary>
/// <param name="Name">Its name in JSON.</param>
/// <param name="Kind">What one of the objects is called before its name, in the text form.</param>
/// <param name="Items">The objects, with their fields.</param>
internal sealed record Section(
    string Name, string Kind, IReadOnlyList<(string Title, (string Name, object? Value)[] Fields)> Items);

/// <summary>
/// What a server is and has, by the read-only commands <c>overview</c>, <c>shares</c>, <c>features</c>, <c>disks</c>,
/// <c>dfs</c>, <c>replication</c>, <c>resources</c> and <c>machines</c>.
/// </summary>
internal static class ServerReport
{
    /// <summary>The namespace that a command reads; null for the other commands.</summary>
    public static string? Namespace(string command) => command switch
    {
        "overview" => ServerOverview.Namespace,
        "shares" => SmbShareManager.Namespace,
        "features" => ServerFeatureManager.Namespace,
        "disks" => StorageManager.Namespace,
        "dfs" => DfsNamespaceManager.Namespace,
        "replication" => DfsReplicationManager.Namespace,
        "resources" => FileResourceManager.Namespace,
        "machines" => HyperVManager.Namespace,
        _ => null,
    };

    /// <summary>
    /// The largest answer to ask for over WinRM, in octets: the default, or more for a command that gets a whole list in one
    /// answer. That of all features of a Windows Server has some 700,000. The server has a limit of its own.
    /// </summary>
    public static uint MaxEnvelopeSize(string command) => command is "features" or "dfs" or "machines" ? 4 * 1024 * 1024 : 512_000U;

    /// <summary>Reads what a command shows, with a client on its namespace.</summary>
    public static async Task<IReadOnlyList<Section>> ReadAsync(
        string command, IWmiRowClient client, CancellationToken cancellationToken) => command switch
        {
            "overview" => Overview(await ServerOverview.ReadAsync(client, cancellationToken)),
            "shares" => await SharesAsync(new(client), cancellationToken),
            "features" => await FeaturesAsync(new(client), cancellationToken),
            "disks" => await DisksAsync(new(client), cancellationToken),
            "dfs" => await DfsAsync(new(client), cancellationToken),
            "replication" => await ReplicationAsync(new(client), cancellationToken),
            "resources" => await ResourcesAsync(new(client), cancellationToken),
            _ => await MachinesAsync(new(client), cancellationToken),
        };

    /// <summary>Each object as the other commands show an instance: its name, then its fields.</summary>
    public static string Text(IReadOnlyList<Section> sections)
    {
        var text = new StringBuilder();
        foreach (var section in sections)
        {
            foreach (var (title, fields) in section.Items)
            {
                text.Append(section.Kind).Append(' ').Append(title).Append('\n');
                foreach (var (name, value) in fields)
                {
                    text.Append("  ").Append(name).Append(" = ").Append(Show(value)).Append('\n');
                }
            }
        }

        return text.ToString();

        static string Show(object? value) => value switch
        {
            null => "NULL",
            IEnumerable<string> items => $"{{{string.Join(", ", items)}}}",
            _ => Scalar(value),
        };
    }

    /// <summary>An object with an array for each section, on one line.</summary>
    public static string Json(IReadOnlyList<Section> sections)
    {
        return $"{{{string.Join(',', sections.Select(s => $"\"{s.Name}\":[{string.Join(',', s.Items.Select(Item))}]"))}}}\n";

        static string Item((string Title, (string Name, object? Value)[] Fields) item) =>
            $"{{{string.Join(',', item.Fields.Select(f => $"\"{f.Name}\":{Show(f.Value)}"))}}}";

        static string Show(object? value) => value switch
        {
            null => "null",
            IEnumerable<string> items => $"[{string.Join(',', items.Select(Quote))}]",
            string or char or Enum or DateTimeOffset => Quote(Scalar(value)),
            _ => Scalar(value),
        };
    }

    /// <summary>A value but a list, such as <c>true</c>, <c>domainV2</c> or <c>2026-12-24T18:30:00Z</c>.</summary>
    private static string Scalar(object value) => value switch
    {
        bool flag => flag ? "true" : "false",
        Enum word => Word(word),
        DateTimeOffset time => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
        TimeSpan time => ((long)time.TotalSeconds).ToString(CultureInfo.InvariantCulture),
        _ => string.Create(CultureInfo.InvariantCulture, $"{value}"),
    };

    /// <summary>The name of a value, or the number of one without a name.</summary>
    private static string Word(Enum value)
    {
        var name = value.ToString();
        return char.ToLowerInvariant(name[0]) + name[1..];
    }

    private static string Quote(string text)
    {
        var quoted = new StringBuilder("\"");
        foreach (var c in text)
        {
            _ = c switch
            {
                '"' or '\\' => quoted.Append('\\').Append(c),
                _ when char.IsControl(c) => quoted.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}"),
                _ => quoted.Append(c),
            };
        }

        return quoted.Append('"').ToString();
    }

    private static Section List<T>(
        string name, string kind, IEnumerable<T> items, Func<T, string> title, Func<T, (string Name, object? Value)[]> fields) =>
        new(name, kind, [.. items.Select(i => (title(i), fields(i)))]);

    private static Section[] Overview(ServerOverview server) =>
    [
        List("servers", "server", [server], s => s.Name, s =>
        [
            ("name", s.Name),
            ("domain", s.Domain),
            ("isInDomain", s.IsInDomain),
            ("system", s.System),
            ("version", s.Version),
            ("manufacturer", s.Manufacturer),
            ("model", s.Model),
            ("processors", s.Processors),
            ("memory", s.Memory),
            ("freeMemory", s.FreeMemory),
            ("started", s.Started),
            ("uptime", s.Uptime),
            ("restartReasons", s.RestartReasons.Select(r => Word(r))),
            ("pendingFileChanges", s.PendingFileChanges),
        ]),
        List("stoppedServices", "service", server.StoppedServices, s => s.Name, s =>
        [
            ("name", s.Name),
            ("displayName", s.DisplayName),
            ("state", s.State),
            ("isDelayed", s.IsDelayed),
            ("isTriggered", s.IsTriggered),
            ("exitCode", s.ExitCode),
        ]),
        List("updates", "update", server.Updates, u => u.Id, u =>
        [
            ("id", u.Id),
            ("kind", u.Kind),
            ("installedOn", u.InstalledOn),
            ("installedBy", u.InstalledBy),
        ]),
    ];

    private static async Task<Section[]> SharesAsync(SmbShareManager shares, CancellationToken cancellationToken) =>
    [
        List("shares", "share", await shares.GetSharesAsync(cancellationToken), s => s.Name, s =>
        [
            ("name", s.Name),
            ("scope", s.Scope),
            ("folder", s.Folder),
            ("description", s.Description),
            ("isSpecial", s.IsSpecial),
            ("isTemporary", s.IsTemporary),
            ("isEncrypted", s.IsEncrypted),
            ("hidesUnreadable", s.HidesUnreadable),
            ("userLimit", s.UserLimit),
            ("currentUsers", s.CurrentUsers),
        ]),
    ];

    private static async Task<Section[]> FeaturesAsync(ServerFeatureManager features, CancellationToken cancellationToken) =>
    [
        List("features", "feature", await features.ListAsync(cancellationToken), f => f.Name, f =>
        [
            ("name", f.Name),
            ("displayName", f.DisplayName),
            ("kind", f.Kind),
            ("state", f.State),
            ("parent", f.Parent),
            ("isConfigurationNeeded", f.IsConfigurationNeeded),
        ]),
    ];

    private static async Task<Section[]> DisksAsync(StorageManager storage, CancellationToken cancellationToken) =>
    [
        List("disks", "disk", await storage.GetDisksAsync(cancellationToken), d => $"{d.Number}", d =>
        [
            ("number", d.Number),
            ("name", d.Name),
            ("serialNumber", d.SerialNumber),
            ("size", d.Size),
            ("largestFreeExtent", d.LargestFreeExtent),
            ("partitionStyle", d.PartitionStyle),
            ("isOffline", d.IsOffline),
            ("isReadOnly", d.IsReadOnly),
            ("isBoot", d.IsBoot),
            ("isSystem", d.IsSystem),
            ("health", d.Health),
        ]),
        List(
            "partitions",
            "partition",
            await storage.GetPartitionsAsync(cancellationToken),
            p => $"{p.Number} of disk {p.DiskNumber}",
            p =>
            [
                ("disk", p.DiskNumber),
                ("number", p.Number),
                ("driveLetter", p.DriveLetter),
                ("offset", p.Offset),
                ("size", p.Size),
                ("isBoot", p.IsBoot),
                ("isSystem", p.IsSystem),
                ("isHidden", p.IsHidden),
                ("isReadOnly", p.IsReadOnly),
                ("volume", p.Volume),
            ]),
        List("volumes", "volume", await storage.GetVolumesAsync(cancellationToken), v => v.Name, v =>
        [
            ("name", v.Name),
            ("driveLetter", v.DriveLetter),
            ("label", v.Label),
            ("fileSystem", v.FileSystem),
            ("size", v.Size),
            ("free", v.Free),
            ("health", v.Health),
        ]),
    ];

    private static async Task<Section[]> DfsAsync(DfsNamespaceManager dfs, CancellationToken cancellationToken)
    {
        var namespaces = await dfs.ListAsync(cancellationToken);
        var (folders, targets) = (new List<DfsFolder>(), new List<DfsTarget>());
        foreach (var root in namespaces)
        {
            targets.AddRange(await dfs.GetTargetsAsync(root, cancellationToken));
            foreach (var folder in await dfs.GetFoldersAsync(root, cancellationToken))
            {
                targets.AddRange(await dfs.GetTargetsAsync(folder, cancellationToken));
                folders.Add(folder);
            }
        }

        return
        [
            List("namespaces", "namespace", namespaces, n => n.Path, n =>
            [
                ("path", n.Path),
                ("kind", n.Kind),
                ("description", n.Description),
                ("isOnline", n.IsOnline),
                ("hidesUnreadable", n.Settings.HasFlag(DfsSettings.HidesUnreadable)),
                ("administrators", n.Administrators),
            ]),
            List("folders", "folder", folders, f => f.Path, f =>
            [
                ("path", f.Path),
                ("description", f.Description),
                ("isOnline", f.IsOnline),
            ]),
            List("targets", "target", targets, t => t.Path, t =>
            [
                ("path", t.Path),
                ("of", t.NamespacePath),
                ("isOnline", t.IsOnline),
                ("priority", t.Priority),
                ("rank", t.Rank),
            ]),
        ];
    }

    private static async Task<Section[]> ReplicationAsync(
        DfsReplicationManager replication, CancellationToken cancellationToken) =>
    [
        List(
            "services",
            "service",
            await replication.GetServiceAsync(cancellationToken) is { } service ? [service] : Array.Empty<DfsReplicationService>(),
            _ => "DFSR",
            s =>
            [
                ("state", s.State),
                ("started", s.Started),
                ("lastPoll", s.LastPoll),
                ("error", s.Error),
            ]),
        List("folders", "folder", await replication.GetFoldersAsync(cancellationToken), f => f.Name, f =>
        [
            ("name", f.Name),
            ("id", f.Id),
            ("group", f.GroupId),
            ("folder", f.Folder),
            ("state", f.State),
            ("isEnabled", f.IsEnabled),
            ("isReadOnly", f.IsReadOnly),
            ("isPrimary", f.IsPrimary),
            ("stagingUse", f.StagingUse),
            ("stagingLimit", f.StagingLimit),
            ("error", f.Error),
        ]),
        List("connections", "connection", await replication.GetConnectionsAsync(cancellationToken), c => c.Partner, c =>
        [
            ("partner", c.Partner),
            ("id", c.Id),
            ("group", c.GroupId),
            ("isInbound", c.IsInbound),
            ("isEnabled", c.IsEnabled),
            ("state", c.State),
            ("lastSuccess", c.LastSuccess),
            ("error", c.Error),
        ]),
    ];

    private static async Task<Section[]> ResourcesAsync(FileResourceManager resources, CancellationToken cancellationToken) =>
    [
        List("quotas", "quota", await resources.GetQuotasAsync(cancellationToken), q => q.Path, q =>
        [
            ("path", q.Path),
            ("description", q.Description),
            ("limit", q.Limit),
            ("usage", q.Usage),
            ("peakUsage", q.PeakUsage),
            ("isSoft", q.IsSoft),
            ("isDisabled", q.IsDisabled),
            ("template", q.Template),
            ("matchesTemplate", q.MatchesTemplate),
        ]),
        List("fileScreens", "file screen", await resources.GetFileScreensAsync(cancellationToken), s => s.Path, s =>
        [
            ("path", s.Path),
            ("description", s.Description),
            ("groups", s.Groups),
            ("isActive", s.IsActive),
            ("template", s.Template),
            ("matchesTemplate", s.MatchesTemplate),
        ]),
        List("fileGroups", "file group", await resources.GetFileGroupsAsync(cancellationToken), g => g.Name, g =>
        [
            ("name", g.Name),
            ("description", g.Description),
            ("included", g.Included),
            ("excluded", g.Excluded),
        ]),
        List("reports", "report", await resources.GetReportsAsync(cancellationToken), r => r.Name, r =>
        [
            ("name", r.Name),
            ("folders", r.Folders),
            ("state", r.State),
            ("lastRun", r.LastRun),
            ("lastFolder", r.LastFolder),
            ("lastError", r.LastError),
        ]),
    ];

    private static async Task<Section[]> MachinesAsync(HyperVManager machines, CancellationToken cancellationToken)
    {
        var summaries = await machines.GetSummariesAsync(cancellationToken);
        var addresses = await machines.GetAddressesAsync(cancellationToken);
        return
        [
            List("machines", "machine", summaries, m => m.Name, m =>
            [
                ("name", m.Name),
                ("id", m.Id.ToString().ToUpperInvariant()),
                ("state", m.State switch
                {
                    2 => "running",
                    3 => "off",
                    var other => other.ToString(CultureInfo.InvariantCulture),
                }),
                ("processors", m.Processors),
                ("processorLoad", m.ProcessorLoad),
                ("memoryMegabytes", m.Memory),
                ("uptime", m.Uptime),
                ("system", m.System),
                ("addresses", (addresses.GetValueOrDefault(m.Id) ?? []).Select(a => a.ToString())),
            ]),
        ];
    }
}
