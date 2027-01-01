using System.Globalization;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

/// <summary>One message of a job (<c>Msvm_Error</c>).</summary>
/// <param name="Id">Its <c>MessageID</c>.</param>
/// <param name="Text">Its text.</param>
/// <param name="Arguments">The values that the text has in it.</param>
/// <param name="Source">The WMI path of what it is about; may be empty.</param>
internal sealed record JobMessage(uint Id, string Text, IReadOnlyList<string> Arguments, string Source)
{
    /// <summary>A message from its CIM-XML; null without a number.</summary>
    public static JobMessage? Parse(string xml)
    {
        string Text(string name) => HyperVClient.ExtractCimXmlProp(xml, name) ?? "";
        return uint.TryParse(Text("MessageID").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var id)
            ? new JobMessage(id, Text("Message").Trim(), HyperVClient.ExtractCimXmlArray(xml, "MessageArguments"), Text("ErrorSource"))
            : null;
    }

    /// <summary>A message that ironwmi gave as an embedded object; null without a number.</summary>
    public static JobMessage? From(WmiRow row) =>
        uint.TryParse(row.Text("MessageID").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var id)
            ? new JobMessage(id, row.Text("Message").Trim(), HyperVClient.ArrayStrings(row, "MessageArguments"), row.Text("ErrorSource"))
            : null;

    /// <summary>Equal when all the arguments are.</summary>
    public bool Equals(JobMessage? other) =>
        other is not null && Id == other.Id && Text == other.Text && Source == other.Source
        && Arguments.SequenceEqual(other.Arguments);

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(Id, Text, Source, Arguments.Count);
}

/// <summary>A method call that ended.</summary>
/// <param name="Output">The output of the method.</param>
/// <param name="Error">Why it failed; null when it did not.</param>
/// <param name="Messages">Also there when the job succeeded: a check that finds problems is a success.</param>
internal sealed record FinishedJob(WmiRow Output, HvException? Error, IReadOnlyList<JobMessage> Messages)
{
    /// <summary>The output, or the error thrown.</summary>
    public WmiRow IntoResult() => Error is null ? Output : throw Error;
}

// Jobs of Hyper-V that are followed to their end, with all that they have to say: the Rust client/jobs.rs.
public sealed partial class HyperVClient
{
    /// <summary><c>JobState</c> of a job that still runs: new, starting, running, suspended or shutting down.</summary>
    internal const ushort UnfinishedFirst = 2;

    /// <inheritdoc cref="UnfinishedFirst"/>
    internal const ushort UnfinishedLast = 6;

    /// <summary><c>JobState</c> of a job that ended well.</summary>
    internal const ushort Completed = 7;

    /// <summary><c>JobState</c> of a job that ended well, with warnings.</summary>
    internal const ushort CompletedWithWarnings = 32768;

    /// <summary>The <c>JobType</c>s of replication, whose actions of the menu stop them in the right way.</summary>
    internal static readonly ushort[] ReplicationJobs = [94, 105, 106, 107, 108, 116, 117, 118, 121, 125];

    internal static bool IsUnfinished(ushort state) => state is >= UnfinishedFirst and <= UnfinishedLast;

    /// <summary>
    /// Call a method and follow its job. <paramref name="label"/> is what <paramref name="follower"/> reads, with how far it is.
    /// The job is cancelled when the follower is. Errors of the method or the job are in the result, not thrown.
    /// </summary>
    internal async Task<FinishedJob> FollowJobAsync(
        string target,
        string method,
        IReadOnlyList<(string Name, object? Value)> arguments,
        string label,
        Follower follower,
        CancellationToken cancellationToken)
    {
        var interval = TimeSpan.FromMilliseconds(400);

        follower.Report($"{label}…");
        var output = await _wmi.InvokeAsync(target, method, arguments, cancellationToken).ConfigureAwait(false);
        var code = CodeOf(output.ReturnValue() ?? 0);
        var job = output.GetReference("Job");
        if (code == 0 || (code == JobStarted && job is null))
        {
            return new FinishedJob(output, null, []);
        }

        if (code != JobStarted || job is null)
        {
            var error = HvException.OperationFailed(
                method, code, string.Create(CultureInfo.InvariantCulture, $"Hyper-V answered with the code {code}."));
            return new FinishedJob(output, error, []);
        }

        var isStopping = false;
        WmiRow row;
        while (true)
        {
            row = await _wmi.GetAsync(job, cancellationToken).ConfigureAwait(false);
            if (!IsUnfinished(row.Number<ushort>("JobState")))
            {
                break;
            }

            if (follower.IsCancelled && !isStopping)
            {
                isStopping = true;
                follower.Report("Cancelling…");
                try
                {
                    await CancelJobAsync(job, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // It goes on to its end, which is told.
                    Log.Warn($"Cannot cancel the operation {method}", e);
                }
            }

            if (!isStopping)
            {
                follower.Report(string.Create(CultureInfo.InvariantCulture, $"{label}: {row.Number<ushort>("PercentComplete")}%"));
            }

            await Task.Delay(interval, cancellationToken).ConfigureAwait(false);
        }

        var state = row.Number<ushort>("JobState");
        var messages = await JobMessagesAsync(job, cancellationToken).ConfigureAwait(false);
        HvException? failure = state is Completed or CompletedWithWarnings
            ? null
            : isStopping
                ? HvException.Cancelled()
                : HvException.OperationFailed(
                    method,
                    row.Number<uint>("ErrorCode"),
                    NonEmpty(row.Text("ErrorDescription"), row.Text("ErrorSummaryDescription")));
        return new FinishedJob(output, failure, messages);
    }

    /// <summary>The operation that runs on each virtual machine, by upper-case identifier.</summary>
    internal async Task<Dictionary<string, VmTask>> VmTasksAsync(CancellationToken cancellationToken)
    {
        var query = string.Create(
            CultureInfo.InvariantCulture,
            $"SELECT * FROM Msvm_ConcreteJob WHERE JobState>={UnfinishedFirst} AND JobState<={UnfinishedLast}");
        var tasks = new Dictionary<string, VmTask>(StringComparer.Ordinal);
        foreach (var job in await QueryAsync(query, cancellationToken).ConfigureAwait(false))
        {
            var path = RowPath(job);
            List<WmiRow> systems;
            try
            {
                systems = await AssociatorsAsync(path, "Msvm_AffectedJobElement", "Msvm_ComputerSystem", cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                // A job that ends meanwhile is not an error.
                continue;
            }

            var jobType = job.Number<ushort>("JobType");
            foreach (var system in systems)
            {
                tasks[system.Text("Name").ToUpperInvariant()] = new VmTask
                {
                    Path = path,
                    Name = NonEmpty(job.Text("Caption"), job.Text("ElementName")),
                    Percent = job.Number<ushort>("PercentComplete"),
                    IsMove = MoveJobs.Contains(jobType),
                    IsCancellable = RowBool(job, "Cancellable") && !ReplicationJobs.Contains(jobType),
                };
            }
        }

        return tasks;
    }

    private async Task<List<JobMessage>> JobMessagesAsync(string job, CancellationToken cancellationToken)
    {
        WmiRow output;
        try
        {
            output = await _wmi.InvokeAsync(job, "GetErrorEx", [], cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // The job has its own description of what failed.
            Log.Debug("Cannot read the messages of a job", e);
            return [];
        }

        // DCOM gives the errors as CIM-XML; WinRM may give them as objects.
        output.TryGetValue("Errors", out var errors);
        var messages = new List<JobMessage>();
        IEnumerable<object?> items = errors switch
        {
            string text => [text],
            Array array => array.Cast<object?>(),
            WmiRow single => [single],
            _ => [],
        };
        foreach (var item in items)
        {
            var message = item switch
            {
                string xml => JobMessage.Parse(xml),
                WmiRow row => JobMessage.From(row),
                _ => null,
            };
            if (message is not null)
            {
                messages.Add(message);
            }
        }

        return messages;
    }
}
