using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>What a method that may give a job returned.</summary>
/// <param name="Output">The output parameters. What the job makes is in them before it exists.</param>
/// <param name="Job">The path of the job; null when the method did everything before it returned.</param>
public sealed record WmiStartedMethod(InstanceType Output, string? Job);

/// <summary>The state of a job: <c>CIM_ConcreteJob</c>.</summary>
/// <param name="State"><c>JobState</c>: 4 is running, 7 is completed.</param>
/// <param name="PercentComplete">How far it is.</param>
/// <param name="Description">What it does, in the language of the server.</param>
/// <param name="ErrorCode">The code of the failure.</param>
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

    internal static WmiJobStatus From(InstanceType job)
    {
        var row = WmiRow.From(job);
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
        HResult = status.ErrorCode == 0 ? unchecked((int)0x8000_4005) : unchecked((int)0x8007_0000 | status.ErrorCode);
    }

    public WmiJobStatus Status { get; }

    private static string Describe(WmiJobStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
        var reason = status.ErrorDescription.Length > 0 ? status.ErrorDescription : "the job did not complete";
        return $"{reason} (state {status.State}, error {status.ErrorCode})";
    }
}

/// <content>Methods that go on after they return: those of the DMTF's profiles, of Hyper-V and of storage.</content>
public sealed partial class WmiClient
{
    /// <summary><c>Method Parameters Checked - Job Started</c>.</summary>
    internal const int JobStarted = 4096;

    /// <summary>
    /// Calls a method and does not wait for its job, if it gives one: <see cref="WaitForJobAsync"/> does. See
    /// <see cref="InvokeAsync"/>.
    /// </summary>
    /// <exception cref="WmiMethodException">The method returned an error.</exception>
    public async Task<WmiStartedMethod> StartMethodAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)>? parameters = null,
        CancellationToken cancellationToken = default)
    {
        var output = await InvokeAsync(path, method, parameters, cancellationToken).ConfigureAwait(false);
        if (WmiMethodException.ReturnValue(output) != JobStarted)
        {
            WmiMethodException.CheckCode(method, output);
            return new(output!, null);
        }

        var job = output!.Get("Job") is CimValue.Reference reference
            ? reference.Value
            : throw new WireFormatException("a job without path");
        return new(output, Relative(job));
    }

    /// <summary>
    /// Calls a method and waits for its job, if it gives one. Cancelling <paramref name="cancellationToken"/> also asks the job
    /// to end.
    /// </summary>
    /// <exception cref="WmiMethodException">The method returned an error.</exception>
    /// <exception cref="WmiJobException">The job failed.</exception>
    public async Task<InstanceType> InvokeAndWaitAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)>? parameters = null,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var (output, job) = await StartMethodAsync(path, method, parameters, cancellationToken).ConfigureAwait(false);
        if (job is null)
        {
            return output;
        }

        try
        {
            await WaitForJobAsync(job, progress, cancellationToken).ConfigureAwait(false);
            return output;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            try
            {
                await CancelJobAsync(job, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                // It ended meanwhile, cannot be cancelled, or the connection is lost: the caller waits no more in any case.
            }

            throw;
        }
    }

    public async Task<WmiJobStatus> GetJobStatusAsync(string job, CancellationToken cancellationToken = default) =>
        WmiJobStatus.From(await GetAsync(job, cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Asks for the state of a job until it ends, at first four times a second and later once a second. There is no time limit:
    /// some jobs take hours.
    /// </summary>
    /// <param name="job">The path of the job.</param>
    /// <param name="progress">Gets each state.</param>
    /// <param name="cancellationToken">Cancels the wait; the job goes on: see <see cref="CancelJobAsync"/>.</param>
    /// <exception cref="WmiJobException">The job failed or was cancelled.</exception>
    public async Task WaitForJobAsync(
        string job, IProgress<WmiJobStatus>? progress = null, CancellationToken cancellationToken = default)
    {
        for (var pause = 250; ; pause = Math.Min(pause * 5 / 4, 1000))
        {
            var status = await GetJobStatusAsync(job, cancellationToken).ConfigureAwait(false);
            progress?.Report(status);
            if (status.IsSuccessful)
            {
                return;
            }

            if (status.IsFinished)
            {
                throw new WmiJobException(status);
            }

            await Task.Delay(pause, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Asks a job to end. It may refuse, or take some time: <see cref="WaitForJobAsync"/> tells.
    /// </summary>
    public async Task CancelJobAsync(string job, CancellationToken cancellationToken = default)
    {
        const string Method = "RequestStateChange";
        const ushort Terminate = 4;
        var output = await InvokeAsync(
            job, Method, [("RequestedState", new CimValue.Uint16(Terminate))], cancellationToken).ConfigureAwait(false);
        if (WmiMethodException.ReturnValue(output) != JobStarted)
        {
            WmiMethodException.CheckCode(Method, output);
        }
    }

    /// <summary>
    /// A path without its server and namespace, which are those of the client. The name that a server has for itself may not be
    /// the one it was reached by.
    /// </summary>
    private static string Relative(string path)
    {
        var quote = path.IndexOfAny(['"', '\'']);
        var colon = (quote < 0 ? path : path[..quote]).IndexOf(':', StringComparison.Ordinal);
        return path[(colon + 1)..];
    }
}
