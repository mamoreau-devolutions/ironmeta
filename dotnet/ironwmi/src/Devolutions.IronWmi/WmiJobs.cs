using System.Diagnostics;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi;

/// <summary>What a method that may give a job returned.</summary>
/// <param name="Output">The output parameters. What the job makes is in them before it exists.</param>
/// <param name="Job">The path of the job; null when the method did everything before it returned.</param>
public sealed record WmiStartedMethod(WmiRow Output, string? Job);

/// <summary>The state of a job: <c>CIM_ConcreteJob</c>.</summary>
/// <param name="State"><c>JobState</c>: 4 is running, 7 is completed.</param>
/// <param name="PercentComplete">How far it is.</param>
/// <param name="Description">What it does, in the language of the server.</param>
/// <param name="ErrorCode">The code of the failure: of Windows or the class, or an <c>HRESULT</c>.</param>
/// <param name="ErrorDescription">Why it failed, in the language of the server.</param>
public sealed record WmiJobStatus(
    int State, int PercentComplete, string Description, int ErrorCode, string ErrorDescription)
{
    /// <summary>Whether the job ended, well or not.</summary>
    /// <remarks>
    /// Completed, terminated, killed, exception; the vendor's: Hyper-V has "completed with warnings", 32768.
    /// </remarks>
    public bool IsFinished => State is (>= 7 and <= 10) or >= 32768;

    public bool IsSuccessful => State is 7 or 32768;

    internal static WmiJobStatus From(WmiRow row)
    {
        return new(
            Number("JobState"),
            Number("PercentComplete"),
            Text("JobStatus", "Caption"),
            Number("ErrorCode"),
            Text("ErrorDescription", "ErrorSummaryDescription"));

        int Number(string name) => row.GetValue<ushort>(name) ?? 0;

        string Text(string name, string other) => row.GetString(name) is { Length: > 0 } text ? text : row.GetString(other) ?? "";
    }
}

/// <summary>A job that a method started failed, or was cancelled by another client.</summary>
public sealed class WmiJobException : Exception
{
    public WmiJobException(WmiJobStatus status)
        : base(Describe(status))
    {
        Status = status;
        HResult = status.ErrorCode switch
        {
            0 => unchecked((int)0x8000_4005),
            > 0 and <= ushort.MaxValue => unchecked((int)0x8007_0000) | status.ErrorCode,
            var code => code,
        };
    }

    public WmiJobStatus Status { get; }

    private static string Describe(WmiJobStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
        var reason = status.ErrorDescription.Length > 0 ? status.ErrorDescription : "the job did not complete";
        return $"{reason} (state {status.State}, error {(uint)status.ErrorCode})";
    }
}

/// <summary>
/// Methods that go on after they return, those of the DMTF's profiles, of Hyper-V and of storage: they give a job. Over DCOM or
/// WinRM.
/// </summary>
/// <param name="client">The client, on the namespace of the objects.</param>
public sealed class WmiJobs(IWmiRowClient client)
{
    /// <summary><c>Method Parameters Checked - Job Started</c>.</summary>
    internal const int JobStarted = 4096;

    /// <summary>
    /// How long to wait for a job, which then goes on: the calls throw a <see cref="TimeoutException"/>. By default there is no
    /// limit, since some jobs take hours.
    /// </summary>
    public TimeSpan? Limit { get; init; }

    /// <summary>
    /// Calls a method and does not wait for its job, if it gives one: <see cref="WaitAsync"/> does. See
    /// <see cref="WmiClient.InvokeRowAsync"/> for the arguments.
    /// </summary>
    /// <exception cref="WmiMethodException">The method returned an error.</exception>
    public async Task<WmiStartedMethod> StartAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, object? Value)>? arguments = null,
        CancellationToken cancellationToken = default)
    {
        var output = await client.InvokeRowAsync(path, method, arguments, cancellationToken).ConfigureAwait(false);
        if (output.GetValue<long>("ReturnValue") != JobStarted)
        {
            WmiMethodException.CheckRow(method, output);
            return new(output, null);
        }

        return new(output, output.GetReference("Job") ?? throw new WireFormatException("a job without path"));
    }

    /// <summary>
    /// Calls a method and waits for its job, if it gives one. Cancelling <paramref name="cancellationToken"/> also asks the job
    /// to end.
    /// </summary>
    /// <exception cref="WmiMethodException">The method returned an error.</exception>
    /// <exception cref="WmiJobException">The job failed.</exception>
    /// <exception cref="TimeoutException">The job goes on after <see cref="Limit"/>.</exception>
    public async Task<WmiRow> RunAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, object? Value)>? arguments = null,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var (output, job) = await StartAsync(path, method, arguments, cancellationToken).ConfigureAwait(false);
        if (job is null)
        {
            return output;
        }

        try
        {
            await WaitAsync(job, progress, cancellationToken).ConfigureAwait(false);
            return output;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            try
            {
                await CancelAsync(job, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                // It ended meanwhile, cannot be cancelled, or the connection is lost: the caller waits no more in any case.
            }

            throw;
        }
    }

    public async Task<WmiJobStatus> GetStatusAsync(string job, CancellationToken cancellationToken = default) =>
        WmiJobStatus.From(await client.GetRowAsync(job, cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Asks for the state of a job until it ends, at first four times a second and later once a second.
    /// </summary>
    /// <param name="job">The path of the job.</param>
    /// <param name="progress">Gets each state.</param>
    /// <param name="cancellationToken">Cancels the wait; the job goes on: see <see cref="CancelAsync"/>.</param>
    /// <exception cref="WmiJobException">The job failed or was cancelled.</exception>
    /// <exception cref="TimeoutException">The job goes on after <see cref="Limit"/>.</exception>
    public async Task WaitAsync(
        string job, IProgress<WmiJobStatus>? progress = null, CancellationToken cancellationToken = default)
    {
        var start = Stopwatch.GetTimestamp();
        var pause = TimeSpan.FromMilliseconds(250);
        while (true)
        {
            var status = await GetStatusAsync(job, cancellationToken).ConfigureAwait(false);
            progress?.Report(status);
            if (status.IsSuccessful)
            {
                return;
            }

            if (status.IsFinished)
            {
                throw new WmiJobException(status);
            }

            if (Limit is { } limit)
            {
                var left = limit - Stopwatch.GetElapsedTime(start);
                if (left <= TimeSpan.Zero)
                {
                    throw new TimeoutException($"the job {job} goes on after {limit}, at {status.PercentComplete} %");
                }

                pause = pause < left ? pause : left;
            }

            await Task.Delay(pause, cancellationToken).ConfigureAwait(false);
            pause = TimeSpan.FromSeconds(Math.Min(pause.TotalSeconds * 1.25, 1));
        }
    }

    /// <summary>
    /// Asks a job to end. It may refuse, or take some time: <see cref="WaitAsync"/> tells.
    /// </summary>
    public async Task CancelAsync(string job, CancellationToken cancellationToken = default)
    {
        const string Method = "RequestStateChange";
        const ushort Terminate = 4;
        var output = await client.InvokeRowAsync(job, Method, [("RequestedState", Terminate)], cancellationToken)
            .ConfigureAwait(false);
        if (output.GetValue<long>("ReturnValue") != JobStarted)
        {
            WmiMethodException.CheckRow(Method, output);
        }
    }
}
