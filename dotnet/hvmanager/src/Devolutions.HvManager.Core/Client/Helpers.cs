using System.Globalization;
using System.Numerics;
using Devolutions.IronWmi;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.HvManager.Core;

/// <summary>The methods of the Rust <c>ironwmi::Row</c> that the client uses: <c>text</c>, <c>number</c>, <c>return_value</c>.</summary>
internal static class RowExtensions
{
    /// <summary>
    /// The text of a string, reference or date property; empty for none. Dates and intervals come back in the DMTF form
    /// (<c>20261230143025.000000-300</c>, <c>00000001020304.000000:000</c>) as in Rust, whatever the transport.
    /// </summary>
    public static string Text(this WmiRow row, string name) =>
        row.TryGetValue(name, out var value) ? AsText(value) ?? "" : "";

    /// <summary>
    /// The integer of a property when it fits <typeparamref name="T"/>, 0 otherwise. A text of digits is read too. Unlike Rust,
    /// a negative value fits a signed <typeparamref name="T"/>.
    /// </summary>
    public static T Number<T>(this WmiRow row, string name)
        where T : struct, INumberBase<T>
    {
        if (!row.TryGetValue(name, out var value))
        {
            return T.Zero;
        }

        return value switch
        {
            byte n => Fit<T, byte>(n),
            sbyte n => Fit<T, sbyte>(n),
            short n => Fit<T, short>(n),
            ushort n => Fit<T, ushort>(n),
            int n => Fit<T, int>(n),
            uint n => Fit<T, uint>(n),
            long n => Fit<T, long>(n),
            ulong n => Fit<T, ulong>(n),
            string text when long.TryParse(text.Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) =>
                Fit<T, long>(n),
            string text when ulong.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n) =>
                Fit<T, ulong>(n),
            _ => T.Zero,
        };
    }

    /// <summary>The <c>ReturnValue</c> of the output of a method; null without one.</summary>
    public static long? ReturnValue(this WmiRow output) =>
        output.TryGetValue("ReturnValue", out var value) && value is not null and not string and not bool
            ? output.Number<long>("ReturnValue")
            : null;

    /// <summary>A value as the Rust <c>CimValue::as_str</c> gives it: strings, references and dates.</summary>
    internal static string? AsText(object? value) => value switch
    {
        string text => text,
        DateTimeOffset date => Dmtf(date),
        TimeSpan interval => DmtfInterval(interval),
        _ => null,
    };

    internal static string Dmtf(DateTimeOffset date)
    {
        var offset = (int)date.Offset.TotalMinutes;
        var sign = offset < 0 ? '-' : '+';
        return string.Create(
            CultureInfo.InvariantCulture, $"{date:yyyyMMddHHmmss.ffffff}{sign}{Math.Abs(offset):D3}");
    }

    internal static string DmtfInterval(TimeSpan interval)
    {
        var micros = interval.Ticks % TimeSpan.TicksPerSecond / TimeSpan.TicksPerMicrosecond;
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{interval.Days:D8}{interval.Hours:D2}{interval.Minutes:D2}{interval.Seconds:D2}.{micros:D6}:000");
    }

    private static T Fit<T, TFrom>(TFrom value)
        where T : struct, INumberBase<T>
        where TFrom : INumberBase<TFrom>
    {
        try
        {
            return T.CreateChecked(value);
        }
        catch (OverflowException)
        {
            return T.Zero;
        }
    }
}

// The free functions of client.rs, and its private methods that the other modules of the client call. They are internal
// static (or private instance) members of HyperVClient so that every Client/*.cs file calls them without qualification, and
// tests reach them through InternalsVisibleTo.
public sealed partial class HyperVClient
{
    // ---------------------------------------------------------------------
    // Rows
    // ---------------------------------------------------------------------

    /// <summary>The path of a row; an error for one without.</summary>
    internal static string RowPath(WmiRow row) =>
        row.Path ?? throw HvException.InvalidInput("WMI instance has no object path");

    /// <summary>Whether a property is the Boolean true.</summary>
    internal static bool RowBool(WmiRow row, string prop) => row.TryGetValue(prop, out var value) && value is true;

    internal static string NonEmpty(string primary, string fallback) =>
        !string.IsNullOrWhiteSpace(primary) ? primary : fallback;

    /// <summary>Notes, which Hyper-V stores as an array with one text.</summary>
    internal static string Notes(WmiRow row) => string.Join('\n', ArrayStrings(row, "Notes"));

    /// <summary>Notes as Hyper-V stores them.</summary>
    internal static string[] NotesValue(string notes) => [notes];

    /// <summary>All the strings of an array property.</summary>
    internal static List<string> ArrayStrings(WmiRow row, string prop)
    {
        row.TryGetValue(prop, out var value);
        switch (value)
        {
            case string text:
                return text.Length > 0 ? [text] : [];
            case Array items:
                var list = new List<string>(items.Length);
                foreach (var item in items)
                {
                    if (RowExtensions.AsText(item) is { } text)
                    {
                        list.Add(text);
                    }
                }

                return list;
            default:
                return [];
        }
    }

    internal static string? FirstStringInArray(WmiRow row, string prop)
    {
        row.TryGetValue(prop, out var value);
        return value switch
        {
            Array { Length: > 0 } items => RowExtensions.AsText(items.GetValue(0)),
            string { Length: > 0 } text => text,
            _ => null,
        };
    }

    internal static string? FirstReferenceInArray(WmiRow row, string prop)
    {
        row.TryGetValue(prop, out var value);
        return value switch
        {
            Array { Length: > 0 } items => items.GetValue(0) as string,
            string { Length: > 0 } text => text,
            _ => null,
        };
    }

    /// <summary>A path without its namespace, for the <c>ASSOCIATORS OF</c> and <c>REFERENCES OF</c> queries.</summary>
    internal static string RelativeObjectPath(string path)
    {
        var colon = path.IndexOf(':', StringComparison.Ordinal);

        // A colon in a key is not the end of a namespace.
        return colon >= 0 && path.AsSpan(0, colon).IndexOfAny('"', '=') < 0 ? path[(colon + 1)..] : path;
    }

    /// <summary>The path of an object with its server, as Hyper-V wants it inside a string.</summary>
    internal static string? FullObjectPath(WmiRow row)
    {
        if (row.Path is not { } path)
        {
            return null;
        }

        return path.StartsWith(@"\\", StringComparison.Ordinal) ? path : $@"\\{row.ServerName ?? "."}\{path}";
    }

    internal static VmState StateOf(VirtualMachine vm) => VmStates.FromCim(unchecked((ushort)vm.State));

    internal static byte ParseGeneration(string subtype) => subtype.EndsWith(":2", StringComparison.Ordinal) ? (byte)2 : (byte)1;

    /// <summary>A <c>ReturnValue</c> as the code of an error: an <c>HRESULT</c> keeps its bits.</summary>
    internal static uint CodeOf(long code) => code is >= 0 and <= uint.MaxValue ? (uint)code : uint.MaxValue;

    /// <summary>An error for a method whose <c>ReturnValue</c> is not 0.</summary>
    internal static HvException MethodFailed(string method, long code) =>
        HvException.OperationFailed(method, CodeOf(code), string.Create(CultureInfo.InvariantCulture, $"Method {method} returned error code {code}"));

    internal static void CheckReturn(WmiRow output, string method)
    {
        var code = output.ReturnValue() ?? 0;
        if (code != 0)
        {
            throw MethodFailed(method, code);
        }
    }

    internal static bool IsGuid(string text)
    {
        if (text.Length != 36)
        {
            return false;
        }

        for (var i = 0; i < text.Length; i++)
        {
            var ok = i is 8 or 13 or 18 or 23 ? text[i] == '-' : char.IsAsciiHexDigit(text[i]);
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    internal static string? ExtractGuid(string text)
    {
        for (var start = 0; start + 36 <= text.Length; start++)
        {
            var candidate = text.Substring(start, 36);
            if (IsGuid(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    internal static List<(string Name, object? Value)> MigrationNetworkProperties(HostMigrationNetwork network) =>
    [
        ("SubnetNumber", network.SubnetNumber),
        ("PrefixLength", network.PrefixLength),
        ("Metric", network.Metric),
    ];

    // ---------------------------------------------------------------------
    // CIM-XML of embedded instances
    // ---------------------------------------------------------------------

    /// <summary>The value of a property in the CIM-XML of an instance; null when it has none.</summary>
    internal static string? ExtractCimXmlProp(string xml, string name) =>
        ExtractCimXmlValues(xml, name, "</PROPERTY>").FirstOrDefault();

    /// <summary>The values of an array property in the CIM-XML of an instance.</summary>
    internal static List<string> ExtractCimXmlArray(string xml, string name) =>
        ExtractCimXmlValues(xml, name, "</PROPERTY.ARRAY>");

    internal static ulong? ExtractCimXmlU64(string xml, string name) =>
        ulong.TryParse(ExtractCimXmlProp(xml, name)?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n)
            ? n
            : null;

    private static List<string> ExtractCimXmlValues(string xml, string name, string end)
    {
        var body = "";
        var start = xml.IndexOf($" NAME=\"{name}\"", StringComparison.Ordinal);
        if (start >= 0)
        {
            var rest = xml.AsSpan(start);
            var close = rest.IndexOf('>');

            // A property without value must not take that of the next one.
            if (close >= 0 && !rest[..close].EndsWith("/"))
            {
                var after = rest[(close + 1)..];
                var stop = after.IndexOf(end, StringComparison.Ordinal);
                body = (stop >= 0 ? after[..stop] : after).ToString();
            }
        }

        var values = new List<string>();
        foreach (var piece in body.Split("<VALUE>").Skip(1))
        {
            var stop = piece.IndexOf("</VALUE>", StringComparison.Ordinal);
            if (stop < 0)
            {
                continue;
            }

            // `&amp;` comes last: what it gives is not to be unescaped again.
            values.Add(piece[..stop]
                .Replace("&lt;", "<", StringComparison.Ordinal)
                .Replace("&gt;", ">", StringComparison.Ordinal)
                .Replace("&quot;", "\"", StringComparison.Ordinal)
                .Replace("&apos;", "'", StringComparison.Ordinal)
                .Replace("&amp;", "&", StringComparison.Ordinal));
        }

        return values;
    }

    // ---------------------------------------------------------------------
    // Labels and times
    // ---------------------------------------------------------------------

    internal static string OperationalStatusLabel(ushort code) => code switch
    {
        2 => "Operating normally",
        3 => "Degraded",
        5 => "Predictive Failure",
        6 => "Error",
        10 => "Stopped",
        11 => "In Service",
        12 => "No Contact",
        13 => "Lost Communication",
        15 => "Dormant",
        _ => "",
    };

    internal static string HeartbeatLabel(ushort code) => code switch
    {
        2 => "OK",
        6 => "Error",
        12 => "No Contact",
        13 => "Lost Communication",
        _ => "",
    };

    internal static string JobStateLabel(ushort code) => code switch
    {
        2 => "New",
        3 => "Starting",
        4 => "Running",
        5 => "Suspended",
        6 => "Shutting Down",
        7 => "Completed",
        8 => "Terminated",
        9 => "Killed",
        10 => "Exception",
        11 => "Service",
        _ => "Unknown",
    };

    /// <summary>The DMTF time, in UTC, <paramref name="days"/> days ago; not before 1970.</summary>
    internal static string DmtfUtcDaysAgo(ulong days)
    {
        var now = (ulong)Math.Max(0, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var back = days > ulong.MaxValue / 86_400 ? ulong.MaxValue : days * 86_400;
        var secs = now > back ? now - back : 0;
        var time = DateTimeOffset.FromUnixTimeSeconds((long)secs);
        return time.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) + ".000000+000";
    }

    // ---------------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------------

    /// <summary>The rows of a WQL query in <c>root\virtualization\v2</c>: the Rust <c>wmi.query</c>.</summary>
    internal Task<List<WmiRow>> QueryAsync(string wql, CancellationToken cancellationToken) =>
        QueryInAsync(HypervNs, wql, cancellationToken);

    /// <summary>The rows of a WQL query in another namespace: the Rust <c>wmi.query_in</c>.</summary>
    internal async Task<List<WmiRow>> QueryInAsync(string ns, string wql, CancellationToken cancellationToken)
    {
        var rows = new List<WmiRow>();
        await foreach (var row in _wmi.QueryAsync(wql, ns, cancellationToken).ConfigureAwait(false))
        {
            rows.Add(row);
        }

        return rows;
    }

    /// <summary>
    /// <c>ASSOCIATORS OF {path} WHERE AssocClass=... ResultClass=...</c>, through the association API of ironwmi, which writes
    /// the query for each transport: prefer it to a WQL text.
    /// </summary>
    internal async Task<List<WmiRow>> AssociatorsAsync(
        string path, string? assocClass, string? resultClass, CancellationToken cancellationToken)
    {
        var filter = new AssociationFilter { AssociationClass = assocClass, ResultClass = resultClass };
        var rows = new List<WmiRow>();
        await foreach (var row in _wmi.AssociatorsAsync(path, filter, cancellationToken).ConfigureAwait(false))
        {
            rows.Add(row);
        }

        return rows;
    }

    /// <summary><c>REFERENCES OF {path} WHERE ResultClass=...</c>: see <see cref="AssociatorsAsync"/>.</summary>
    internal async Task<List<WmiRow>> ReferencesAsync(string path, string? resultClass, CancellationToken cancellationToken)
    {
        var filter = new AssociationFilter { ResultClass = resultClass };
        var rows = new List<WmiRow>();
        await foreach (var row in _wmi.ReferencesAsync(path, filter, cancellationToken).ConfigureAwait(false))
        {
            rows.Add(row);
        }

        return rows;
    }

    /// <summary>The virtual machine with an identifier; <see cref="HvErrorKind.NotFound"/> without.</summary>
    internal async Task<VirtualMachine> RequireVmAsync(string vmId, CancellationToken cancellationToken)
    {
        var vm = Guid.TryParse(vmId, out var id)
            ? await new HyperVManager(_wmi).FindMachineAsync(id, cancellationToken).ConfigureAwait(false)
            : null;
        return vm ?? throw HvException.NotFound("VirtualMachine", vmId);
    }

    internal async Task<VirtualMachineCheckpoint> FindCheckpointAsync(
        string vmId, string checkpointId, CancellationToken cancellationToken)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var checkpoints = await new HyperVManager(_wmi).GetCheckpointsAsync(vm, cancellationToken).ConfigureAwait(false);
        return checkpoints.FirstOrDefault(c => c.Id.Equals(checkpointId, StringComparison.OrdinalIgnoreCase))
            ?? throw HvException.NotFound("Checkpoint", checkpointId);
    }

    /// <summary>The settings of a virtual machine as it is now (not those of a checkpoint).</summary>
    internal async Task<WmiRow> RealizedVssdAsync(string vmId, CancellationToken cancellationToken)
    {
        var id = vmId.ToUpperInvariant();
        var rows = await QueryAsync(
            $"SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{id}' AND VirtualSystemType='{RealizedSystem}'",
            cancellationToken).ConfigureAwait(false);
        return rows.FirstOrDefault() ?? throw HvException.NotFound("Msvm_VirtualSystemSettingData", id);
    }

    /// <summary>The path of the only instance of a service class, such as <see cref="VmManagementService"/>.</summary>
    internal async Task<string> SingletonServiceAsync(string className, CancellationToken cancellationToken)
    {
        var rows = await QueryAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false);
        var first = rows.FirstOrDefault() ?? throw HvException.NotFound("WMI service", className);
        return RowPath(first);
    }

    internal async Task<string> HostComputerSystemPathAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_ComputerSystem", cancellationToken).ConfigureAwait(false);
        var host = rows.FirstOrDefault(r => !IsGuid(r.Text("Name")))
            ?? throw HvException.NotFound("Host Msvm_ComputerSystem", Config.Host);
        return RowPath(host);
    }

    // ---------------------------------------------------------------------
    // Methods and jobs
    // ---------------------------------------------------------------------

    /// <summary>
    /// Call a method and wait for its job, if it starts one: the output, or <see cref="HvErrorKind.OperationFailed"/>.
    /// </summary>
    internal async Task<WmiRow> RunJobAsync(
        string targetPath,
        string method,
        IReadOnlyList<(string Name, object? Value)> arguments,
        CancellationToken cancellationToken)
    {
        var output = await _wmi.InvokeAsync(targetPath, method, arguments, cancellationToken).ConfigureAwait(false);
        var code = output.ReturnValue() ?? 0;
        if (code == 0)
        {
            return output;
        }

        if (code == JobStarted)
        {
            var jobPath = output.GetReference("Job")
                ?? throw HvException.OperationFailed(method, JobStarted, "Hyper-V started a job without returning a Job reference.");
            var status = await WaitForJobAsync(jobPath, cancellationToken).ConfigureAwait(false);
            if (!status.IsSuccessful)
            {
                throw HvException.OperationFailed(method, status.ErrorCode, status.ToString());
            }

            return output;
        }

        throw MethodFailed(method, code);
    }

    /// <summary>
    /// Start an operation that can last for hours. Only a failure within its first seconds is reported here: the rest is
    /// followed as a Hyper-V task.
    /// </summary>
    internal async Task StartJobAsync(
        string targetPath,
        string method,
        IReadOnlyList<(string Name, object? Value)> arguments,
        CancellationToken cancellationToken)
    {
        var grace = TimeSpan.FromSeconds(4);

        var output = await _wmi.InvokeAsync(targetPath, method, arguments, cancellationToken).ConfigureAwait(false);
        var code = CodeOf(output.ReturnValue() ?? 0);
        if (code == 0)
        {
            return;
        }

        if (code != JobStarted)
        {
            throw HvException.OperationFailed(
                method, code, string.Create(CultureInfo.InvariantCulture, $"Method {method} returned error code {code}"));
        }

        if (output.GetReference("Job") is not { } jobPath)
        {
            return;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(grace);
        JobStatus status;
        try
        {
            status = await WaitForJobAsync(jobPath, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Still running.
            return;
        }

        if (!status.IsSuccessful)
        {
            throw HvException.OperationFailed(method, status.ErrorCode, status.ToString());
        }
    }

    internal async Task<JobStatus> WaitForJobAsync(string jobPath, CancellationToken cancellationToken)
    {
        while (true)
        {
            var row = await _wmi.GetAsync(jobPath, cancellationToken).ConfigureAwait(false);
            var status = new JobStatus(
                row.Number<ushort>("JobState"),
                row.Number<ushort>("PercentComplete"),
                NonEmpty(row.Text("JobStatus"), row.Text("Caption")),
                row.Number<uint>("ErrorCode"),
                NonEmpty(row.Text("ErrorDescription"), row.Text("ErrorSummaryDescription")));
            if (status.IsFinished)
            {
                return status;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken).ConfigureAwait(false);
        }
    }

    // ---------------------------------------------------------------------
    // Resource settings
    // ---------------------------------------------------------------------

    internal Task<WmiRow> AddResourceSettingsAsync(
        string servicePath, string vssdPath, IReadOnlyList<string> xmls, CancellationToken cancellationToken) =>
        RunJobAsync(
            servicePath,
            "AddResourceSettings",
            [("AffectedConfiguration", vssdPath), ("ResourceSettings", xmls.ToArray())],
            cancellationToken);

    internal Task<WmiRow> ModifyResourceSettingsAsync(
        string servicePath, IReadOnlyList<string> xmls, CancellationToken cancellationToken) =>
        RunJobAsync(servicePath, "ModifyResourceSettings", [("ResourceSettings", xmls.ToArray())], cancellationToken);

    /// <param name="paths">The paths of the settings: an array of references.</param>
    internal Task<WmiRow> RemoveResourceSettingsAsync(
        string servicePath, IReadOnlyList<string> paths, CancellationToken cancellationToken) =>
        RunJobAsync(servicePath, "RemoveResourceSettings", [("ResourceSettings", paths.ToArray())], cancellationToken);

    /// <summary>The default settings of a kind of resource, to change and add.</summary>
    internal async Task<WmiRow> DefaultResourceTemplateAsync(string resourceSubtype, CancellationToken cancellationToken)
    {
        var caps = await QueryAsync(
            $"SELECT * FROM Msvm_AllocationCapabilities WHERE ResourceSubType='{resourceSubtype}'",
            cancellationToken).ConfigureAwait(false);
        var cap = caps.FirstOrDefault() ?? throw HvException.NotFound("AllocationCapabilities", resourceSubtype);
        var refs = await ReferencesAsync(RowPath(cap), "Msvm_SettingsDefineCapabilities", cancellationToken)
            .ConfigureAwait(false);
        foreach (var r in refs)
        {
            if (r.Number<ushort>("ValueRole") == 0 && r.GetReference("PartComponent") is { } part)
            {
                return await _wmi.GetAsync(part, cancellationToken).ConfigureAwait(false);
            }
        }

        throw HvException.NotFound("Default resource template", resourceSubtype);
    }

    internal async Task<List<VmStorageController>> LoadStorageControllersAsync(
        string vmId, CancellationToken cancellationToken)
    {
        var rasds = await QueryAsync(
            $"SELECT * FROM Msvm_ResourceAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
            cancellationToken).ConfigureAwait(false);
        List<WmiRow> storageRows;
        try
        {
            storageRows = await QueryAsync(
                $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            storageRows = [];
        }

        var controllers = new List<(VmStorageController Controller, List<VmDriveAttachment> Drives)>();
        foreach (var row in rasds)
        {
            ControllerKind kind;
            switch (row.Text("ResourceSubType"))
            {
                case "Microsoft:Hyper-V:Emulated IDE Controller":
                    kind = ControllerKind.Ide;
                    break;
                case "Microsoft:Hyper-V:Synthetic SCSI Controller":
                    kind = ControllerKind.Scsi;
                    break;
                default:
                    continue;
            }

            var number = uint.TryParse(row.Text("Address"), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0;
            var controller = new VmStorageController
            {
                InstanceId = row.Text("InstanceID"),
                Path = row.Path ?? "",
                Kind = kind,
                ControllerNumber = number,
                Name = string.Create(CultureInfo.InvariantCulture, $"{kind.Label()} {number}"),
            };
            controllers.Add((controller, []));
        }

        foreach (var row in rasds)
        {
            DriveKind driveKind;
            switch (row.Text("ResourceSubType"))
            {
                case "Microsoft:Hyper-V:Synthetic Disk Drive":
                    driveKind = DriveKind.HardDrive;
                    break;
                case "Microsoft:Hyper-V:Synthetic DVD Drive":
                    driveKind = DriveKind.DvdDrive;
                    break;
                default:
                    continue;
            }

            var location = uint.TryParse(row.Text("AddressOnParent"), NumberStyles.None, CultureInfo.InvariantCulture, out var l)
                ? l
                : 0;

            // Match media (VHD/VHDX/ISO) attached to this drive (normalize `\\` escaping in WMI Parent paths).
            var driveId = row.Text("InstanceID").ToLowerInvariant();
            var media = storageRows.FirstOrDefault(s => Normalized(s.Text("Parent")).Contains(driveId, StringComparison.Ordinal));

            var parent = Normalized(row.Text("Parent"));
            var index = controllers.FindIndex(
                c => parent.Contains(c.Controller.InstanceId.ToLowerInvariant(), StringComparison.Ordinal));
            if (index < 0)
            {
                continue;
            }

            var controller = controllers[index].Controller;
            controllers[index].Drives.Add(new VmDriveAttachment
            {
                DrivePath = row.Path ?? "",
                MediaPath = media?.Path,
                Kind = driveKind,
                ControllerKind = controller.Kind,
                ControllerNumber = controller.ControllerNumber,
                ControllerLocation = location,
                HostResourcePath = media is null ? "" : FirstStringInArray(media, "HostResource") ?? "",
                IopsReservation = media?.Number<ulong>("IOPSReservation") ?? 0,
                IopsLimit = media?.Number<ulong>("IOPSLimit") ?? 0,
            });
        }

        return
        [
            .. controllers
                .OrderBy(c => c.Controller.Kind == ControllerKind.Scsi)
                .ThenBy(c => c.Controller.ControllerNumber)
                .Select(c => c.Controller with { Drives = [.. c.Drives.OrderBy(d => d.ControllerLocation)] }),
        ];

        static string Normalized(string path) => path.Replace(@"\\", @"\", StringComparison.Ordinal).ToLowerInvariant();
    }

    internal async Task<List<IntegrationServiceSetting>> LoadIntegrationServicesAsync(
        string vmId, CancellationToken cancellationToken)
    {
        (string ClassName, string Label)[] classes =
        [
            ("Msvm_ShutdownComponentSettingData", "Operating system shutdown"),
            ("Msvm_TimeSyncComponentSettingData", "Time synchronization"),
            ("Msvm_KvpExchangeComponentSettingData", "Data Exchange"),
            ("Msvm_HeartbeatComponentSettingData", "Heartbeat"),
            ("Msvm_VssComponentSettingData", "Backup (volume snapshot)"),
            ("Msvm_GuestServiceInterfaceComponentSettingData", "Guest services"),
        ];
        var list = new List<IntegrationServiceSetting>();
        foreach (var (className, label) in classes)
        {
            List<WmiRow> rows;
            try
            {
                rows = await QueryAsync(
                    $"SELECT * FROM {className} WHERE InstanceID LIKE 'Microsoft:{vmId}%'", cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                continue;
            }

            if (rows.FirstOrDefault() is { } row)
            {
                list.Add(new IntegrationServiceSetting
                {
                    ClassName = className,
                    Path = row.Path ?? "",
                    DisplayName = label,
                    Enabled = row.Number<ushort>("EnabledState") == Enabled,
                });
            }
        }

        return list;
    }

    /// <summary>The state of a job: the Rust <c>ironwmi::JobStatus</c>.</summary>
    internal sealed record JobStatus(ushort State, ushort PercentComplete, string Description, uint ErrorCode, string ErrorDescription)
    {
        /// <summary>Completed, terminated, killed, exception, or one of Hyper-V's (32768 is "completed with warnings").</summary>
        public bool IsFinished => State is (>= 7 and <= 10) or >= 32768;

        public bool IsSuccessful => State is 7 or 32768;

        /// <summary>Why it did not succeed.</summary>
        public override string ToString()
        {
            var reason = ErrorDescription.Length > 0 ? ErrorDescription : "the job did not complete";
            return string.Create(CultureInfo.InvariantCulture, $"{reason} (state {State}, error {ErrorCode})");
        }
    }
}
