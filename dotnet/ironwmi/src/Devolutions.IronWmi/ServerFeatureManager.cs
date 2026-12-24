using System.Diagnostics;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

public enum ServerFeatureKind
{
    Role = 0,
    RoleService = 1,
    Feature = 2,
}

public enum ServerFeatureState
{
    Available = 0,
    Installed = 1,

    /// <summary>Removed once the server has restarted.</summary>
    RemovePending = 2,

    /// <summary>Installed once the server has restarted.</summary>
    AddPending = 3,

    /// <summary>The server does not know it.</summary>
    NotPresent = 4,

    /// <summary>Its files are not on the server: adding it takes a source, or Windows Update.</summary>
    FilesRemoved = 5,
}

/// <summary>A role, a service of a role, or a feature of a server.</summary>
public sealed record ServerFeature
{
    internal ServerFeature(WmiRow row)
    {
        const byte NotConfigured = 1;
        Name = row.GetString("UniqueName") ?? "";
        Descriptor = row.GetObject("Descriptor")?.ClassName ?? "";
        if (Name.Length == 0 || Descriptor.Length == 0)
        {
            throw new WireFormatException("a feature without name or descriptor");
        }

        DisplayName = row.GetString("DisplayName") ?? "";
        Description = row.GetString("Description") ?? "";
        Kind = (ServerFeatureKind)(row.GetValue<byte>("FeatureType") ?? 0);
        State = (ServerFeatureState)(row.GetValue<byte>("Installed") ?? 0);
        Parent = row.GetString("ParentName") is { Length: > 0 } parent ? parent : null;
        Parts = row.GetArray<string>("SubFeatures");
        Needs = row.GetArray<string>("NonAncestorDependencies");
        IsDefault = row.GetValue<bool>("InstallWithParentByDefault") ?? false;
        IsConfigurationNeeded = IsInstalled && row.GetValue<byte>("ConfigurationStatus") == NotConfigured;
    }

    /// <summary>Such as <c>Web-Server</c>.</summary>
    public string Name { get; }

    /// <summary>In the language of the server.</summary>
    public string DisplayName { get; }

    public string Description { get; }

    public ServerFeatureKind Kind { get; }

    public ServerFeatureState State { get; }

    public bool IsInstalled => State == ServerFeatureState.Installed;

    /// <summary>The one that it is a part of; null for none.</summary>
    public string? Parent { get; }

    /// <summary>Its parts.</summary>
    public IReadOnlyList<string> Parts { get; }

    /// <summary>The others that it needs, besides those that it is a part of.</summary>
    public IReadOnlyList<string> Needs { get; }

    /// <summary>Whether adding the one that it is a part of is meant to add it too.</summary>
    public bool IsDefault { get; }

    /// <summary>Whether it is installed and waits for someone to configure it.</summary>
    public bool IsConfigurationNeeded { get; }

    /// <summary>The class that stands for it in the calls that add and remove it.</summary>
    internal string Descriptor { get; }

    /// <summary>
    /// What to add for some features to work: they, those that they are a part of and those that they need, without the installed
    /// ones.
    /// </summary>
    /// <param name="all">What <see cref="ServerFeatureManager.ListAsync"/> gave.</param>
    /// <param name="names">The names of the features.</param>
    /// <exception cref="ArgumentException">There is no such feature.</exception>
    public static IReadOnlyList<ServerFeature> ToAdd(IReadOnlyList<ServerFeature> all, params IEnumerable<string> names) =>
        [.. Closure(all, names, Requirements).Where(
            f => f.State is not (ServerFeatureState.Installed or ServerFeatureState.AddPending))];

    /// <summary>
    /// What to remove with some features: they, their parts, and those that need one of these. Only the installed ones.
    /// </summary>
    /// <param name="all">What <see cref="ServerFeatureManager.ListAsync"/> gave.</param>
    /// <param name="names">The names of the features.</param>
    /// <exception cref="ArgumentException">There is no such feature.</exception>
    public static IReadOnlyList<ServerFeature> ToRemove(
        IReadOnlyList<ServerFeature> all, params IEnumerable<string> names) =>
        [.. Closure(
            all,
            names,
            feature => all.Where(f => Requirements(f).Contains(feature.Name, StringComparer.OrdinalIgnoreCase)).Select(f => f.Name))
            .Where(f => f.IsInstalled)];

    private static IEnumerable<string> Requirements(ServerFeature feature) =>
        feature.Parent is { } parent ? feature.Needs.Append(parent) : feature.Needs;

    /// <summary>The features, those related to them, those related to these, and so on, in the order of the list.</summary>
    private static IEnumerable<ServerFeature> Closure(
        IReadOnlyList<ServerFeature> all, IEnumerable<string> names, Func<ServerFeature, IEnumerable<string>> related)
    {
        ArgumentNullException.ThrowIfNull(all);
        ArgumentNullException.ThrowIfNull(names);
        var known = all.ToDictionary(f => f.Name, StringComparer.OrdinalIgnoreCase);
        var found = new HashSet<ServerFeature>(ReferenceEqualityComparer.Instance);
        var left = new Stack<string>(names);
        while (left.TryPop(out var name))
        {
            var feature = known.GetValueOrDefault(name) ?? throw new ArgumentException($"no feature {name}", nameof(names));
            if (found.Add(feature))
            {
                foreach (var other in related(feature))
                {
                    left.Push(other);
                }
            }
        }

        return all.Where(found.Contains);
    }
}

/// <summary>
/// A change that goes on in the server, whatever becomes of the client: <see cref="ServerFeatureManager.WaitAsync"/> follows it.
/// </summary>
public readonly record struct ServerFeatureRequest
{
    /// <summary>Another number than any other request: the server knows it by that alone.</summary>
    private ServerFeatureRequest(ulong high, ulong low) => (High, Low) = (high, low);

    private ulong High { get; }

    private ulong Low { get; }

    internal static ServerFeatureRequest New()
    {
        var octets = RandomNumberGenerator.GetBytes(16);
        return new(BitConverter.ToUInt64(octets, 0), BitConverter.ToUInt64(octets, 8));
    }

    internal Task<CimValue> ToArgumentAsync(IWmiRowClient client, CancellationToken cancellationToken) =>
        client.NewObjectAsync("MSFT_ServerManagerRequestGuid", [("HighHalf", High), ("LowHalf", Low)], cancellationToken);
}

/// <summary>How far a change is.</summary>
/// <param name="IsFinished">Whether it ended.</param>
/// <param name="PercentComplete">How far it is.</param>
/// <param name="IsRestartNeeded">
/// Whether the server has to restart before the change is complete. Nothing here restarts it.
/// </param>
/// <param name="Warnings">In the language of the server.</param>
public sealed record ServerFeatureStatus(
    bool IsFinished, int PercentComplete, bool IsRestartNeeded, IReadOnlyList<string> Warnings);

/// <summary>What a change came to.</summary>
/// <param name="IsRestartNeeded">
/// Whether the server has to restart before the change is complete. Nothing here restarts it.
/// </param>
/// <param name="Warnings">In the language of the server.</param>
/// <param name="Features">The features with their new state, those that the server tells.</param>
public sealed record ServerFeatureChange(
    bool IsRestartNeeded, IReadOnlyList<string> Warnings, IReadOnlyList<ServerFeature> Features);

/// <summary>
/// The roles and features of a server, over DCOM or WinRM: <c>MSFT_ServerManagerDeploymentTasks</c>.
/// </summary>
/// <remarks>
/// The server adds and removes what it is told to, no more: <see cref="ServerFeature.ToAdd"/> and
/// <see cref="ServerFeature.ToRemove"/> complete a choice. It never restarts by itself:
/// <see cref="ServerFeatureChange.IsRestartNeeded"/> says that it should.
/// </remarks>
/// <param name="client">The client, on the namespace <see cref="Namespace"/>.</param>
public sealed class ServerFeatureManager(IWmiRowClient client)
{
    /// <summary>The namespace that the client has to be on.</summary>
    public const string Namespace = @"root\Microsoft\Windows\ServerManager";

    private const string Tasks = "MSFT_ServerManagerDeploymentTasks";

    /// <summary>The roles and features of the server of a client, whatever its namespace.</summary>
    public ServerFeatureManager(WmiQueryClient client)
        : this((client ?? throw new ArgumentNullException(nameof(client))).InNamespace(Namespace))
    {
    }

    /// <summary>
    /// How long to wait for the server, which then goes on: the calls throw a <see cref="TimeoutException"/>. By default there is
    /// no limit: some features take an hour.
    /// </summary>
    public TimeSpan? Limit { get; init; }

    /// <summary>
    /// All roles and features, installed or not. The first call after a while can take minutes: the server prepares the answer.
    /// </summary>
    /// <remarks>
    /// The answer has more than half a million octets: over WinRM, a server refuses it by default. It takes a larger
    /// <c>MaxEnvelopeSizekb</c> in its configuration, and as much in <see cref="WmiQueryClient.MaxEnvelopeSize"/>, or DCOM.
    /// </remarks>
    public async Task<IReadOnlyList<ServerFeature>> ListAsync(CancellationToken cancellationToken = default)
    {
        (string, object?)[] arguments =
            [("RequestGuid", await ServerFeatureRequest.New().ToArgumentAsync(client, cancellationToken).ConfigureAwait(false))];
        var first = await CallAsync("GetServerComponentsAsync", arguments, cancellationToken).ConfigureAwait(false);
        var (_, features) = await FollowAsync(
            first, "GetEnumerationRequestState", arguments, "EnumerationState", null, cancellationToken).ConfigureAwait(false);
        return features;
    }

    /// <summary>
    /// Adds features, those of <see cref="ServerFeature.ToAdd"/>, and waits: see <see cref="StartAddAsync"/> and
    /// <see cref="WaitAsync"/>.
    /// </summary>
    public async Task<ServerFeatureChange> AddAsync(
        IReadOnlyList<ServerFeature> features,
        IReadOnlyList<string>? sources = null,
        IProgress<ServerFeatureStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var request = await StartAddAsync(features, sources, cancellationToken).ConfigureAwait(false);
        return await WaitAsync(request, progress, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Asks the server to add features.</summary>
    /// <param name="features">The features.</param>
    /// <param name="sources">
    /// Folders that the server can read, with the files of those that are <see cref="ServerFeatureState.FilesRemoved"/>: without
    /// any, it asks Windows Update.
    /// </param>
    /// <param name="cancellationToken">Cancels the wait for the answer; the change may still begin.</param>
    public Task<ServerFeatureRequest> StartAddAsync(
        IReadOnlyList<ServerFeature> features,
        IReadOnlyList<string>? sources = null,
        CancellationToken cancellationToken = default)
    {
        var arguments = new List<(string, object?)> { ("ScanForUpdates", false) };
        if (sources is { Count: > 0 })
        {
            arguments.Add(("Source", sources));
        }

        return StartAsync("AddServerComponentAsync", features, arguments, cancellationToken);
    }

    /// <summary>
    /// Removes features, those of <see cref="ServerFeature.ToRemove"/>, and waits: see <see cref="StartRemoveAsync"/> and
    /// <see cref="WaitAsync"/>.
    /// </summary>
    public async Task<ServerFeatureChange> RemoveAsync(
        IReadOnlyList<ServerFeature> features,
        bool deletesFiles = false,
        IProgress<ServerFeatureStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var request = await StartRemoveAsync(features, deletesFiles, cancellationToken).ConfigureAwait(false);
        return await WaitAsync(request, progress, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Asks the server to remove features.</summary>
    /// <param name="features">The features.</param>
    /// <param name="deletesFiles">Also their files: adding them again takes a source.</param>
    /// <param name="cancellationToken">Cancels the wait for the answer; the change may still begin.</param>
    public Task<ServerFeatureRequest> StartRemoveAsync(
        IReadOnlyList<ServerFeature> features, bool deletesFiles = false, CancellationToken cancellationToken = default) =>
        StartAsync("RemoveServerComponentAsync", features, [("DeleteComponents", deletesFiles)], cancellationToken);

    /// <summary>Asks for the state of a change until it ends.</summary>
    /// <param name="request">The change.</param>
    /// <param name="progress">Gets each state.</param>
    /// <param name="cancellationToken">Cancels the wait; the change goes on: nothing stops it.</param>
    /// <exception cref="WmiJobException">The change failed.</exception>
    /// <exception cref="TimeoutException">The change goes on after <see cref="Limit"/>.</exception>
    public async Task<ServerFeatureChange> WaitAsync(
        ServerFeatureRequest request,
        IProgress<ServerFeatureStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        (string, object?)[] arguments =
        [
            ("KeepAlterationStateOnRestartRequired", false),
            ("RequestGuid", await request.ToArgumentAsync(client, cancellationToken).ConfigureAwait(false)),
        ];
        var (status, features) = await FollowAsync(
            null, "GetAlterationRequestState", arguments, "AlterationState", progress, cancellationToken).ConfigureAwait(false);
        return new(status.IsRestartNeeded, status.Warnings, features);
    }

    private static ServerFeatureStatus StatusOf(WmiRow output, string name)
    {
        const byte Completed = 1;
        const byte Failed = 2;
        var row = output.GetObject(name) ?? throw new WireFormatException("a request for features without state");
        var (done, total) = (row.GetValue<long>("ProgressTicks") ?? 0, row.GetValue<long>("TotalTicks") ?? 0);
        var percent = total == 0 ? 0 : (int)Math.Min(done * 100 / total, 100);
        var state = row.GetValue<byte>("RequestState") ?? 0;
        if (state >= Failed)
        {
            const int Exception = 10;
            var error = row.GetObject("Error");
            var id = error?.GetString("ErrorId") ?? "";
            var message = error?.GetString("ErrorMessage") is { Length: > 0 } text ? text : id;
            throw new WmiJobException(new(Exception, percent, id, 0, message));
        }

        return new(state == Completed, percent, row.GetValue<bool>("RestartRequired") ?? false, row.GetArray<string>("Warnings"));
    }

    private async Task<ServerFeatureRequest> StartAsync(
        string method,
        IReadOnlyList<ServerFeature> features,
        List<(string Name, object? Value)> arguments,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(features);
        ArgumentOutOfRangeException.ThrowIfZero(features.Count);
        var descriptors = new List<CimValue>(features.Count);
        foreach (var feature in features)
        {
            descriptors.Add(await client.NewObjectAsync(feature.Descriptor, [], cancellationToken).ConfigureAwait(false));
        }

        var request = ServerFeatureRequest.New();
        arguments.Add(("RequestGuid", await request.ToArgumentAsync(client, cancellationToken).ConfigureAwait(false)));
        arguments.Add(("ServerComponentDescriptors", descriptors));
        StatusOf(await CallAsync(method, arguments, cancellationToken).ConfigureAwait(false), "AlterationState");
        return request;
    }

    private async Task<WmiRow> CallAsync(
        string method, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken)
    {
        var output = await client.InvokeRowAsync(Tasks, method, arguments, cancellationToken).ConfigureAwait(false);
        WmiMethodException.CheckRow(method, output);
        return output;
    }

    /// <summary>Calls a method until the request ends, after the first answer if there is one already.</summary>
    private async Task<(ServerFeatureStatus Status, List<ServerFeature> Features)> FollowAsync(
        WmiRow? output,
        string method,
        IReadOnlyList<(string Name, object? Value)> arguments,
        string state,
        IProgress<ServerFeatureStatus>? progress,
        CancellationToken cancellationToken)
    {
        var start = Stopwatch.GetTimestamp();
        var pause = TimeSpan.FromMilliseconds(250);
        var features = new List<ServerFeature>();
        while (true)
        {
            output ??= await CallAsync(method, arguments, cancellationToken).ConfigureAwait(false);
            features.AddRange(output.GetArray<WmiRow>("ServerComponents").Select(row => new ServerFeature(row)));
            var status = StatusOf(output, state);
            progress?.Report(status);
            if (status.IsFinished)
            {
                return (status, features);
            }

            if (Limit is { } limit)
            {
                var left = limit - Stopwatch.GetElapsedTime(start);
                if (left <= TimeSpan.Zero)
                {
                    throw new TimeoutException(
                        $"the server goes on with the features after {limit}, at {status.PercentComplete} %");
                }

                pause = pause < left ? pause : left;
            }

            await Task.Delay(pause, cancellationToken).ConfigureAwait(false);
            pause = TimeSpan.FromSeconds(Math.Min(pause.TotalSeconds * 1.25, 2));
            output = null;
        }
    }
}
