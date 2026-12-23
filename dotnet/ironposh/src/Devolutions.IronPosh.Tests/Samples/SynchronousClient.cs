using System.Collections;
using System.Collections.Concurrent;
using System.Net;
using System.Security;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Tests.Samples;

/// <summary>What a command has given so far.</summary>
internal sealed class CommandOutput
{
    public List<PsValue> Objects { get; } = [];

    public string? Verbose { get; set; }

    public string? Debug { get; set; }

    public string? Warning { get; set; }

    public PsErrorRecord? Error { get; set; }

    /// <summary>What the script asks, until it is answered.</summary>
    public PsHostCall? HostCall { get; set; }

    public bool Done { get; set; }
}

/// <summary>A script asked for something, and nobody is there to answer.</summary>
internal sealed class UnexpectedPromptException(PsHostCall call)
    : Exception($"the shell attempted to prompt while in non-interactive mode: {call.Method}")
{
    public PsHostCall Call { get; } = call;
}

/// <summary>
/// How an application with a synchronous client, which starts a command and then asks again and again for its output,
/// can keep it: that client over a <see cref="RunspacePool"/>, on whatever transport.
/// </summary>
internal sealed class SynchronousClient(Func<IPsrpTransport> connect) : IDisposable
{
    private readonly ConcurrentDictionary<string, RunningCommand> _commands = new(StringComparer.OrdinalIgnoreCase);
    private RunspacePool? _pool;

    /// <summary>Run each time a shell is opened.</summary>
    public Action<SynchronousClient>? LoginScript { get; set; }

    private sealed record RunningCommand(RunningPipeline Pipeline, BlockingCollection<object> Events, Task Reading);

    /// <summary>One command at a time: the calls of the host are those of the command that runs.</summary>
    private sealed class Host(SynchronousClient client) : PsHost
    {
        public TaskCompletionSource<PsValue?>? Answer { get; private set; }

        public override async ValueTask<PsValue?> InvokeAsync(PsHostCall call, CancellationToken cancellationToken)
        {
            if (!call.NeedsResponse)
            {
                return await base.InvokeAsync(call, cancellationToken);
            }

            Answer = new(TaskCreationOptions.RunContinuationsAsynchronously);
            client._events!.Add(call, cancellationToken);
            return await Answer.Task.WaitAsync(cancellationToken);
        }
    }

    private Host? _host;

    /// <summary>
    /// What the last command says, and asks: a script may ask before <see cref="RunCommand"/> has the number of its command.
    /// </summary>
    private volatile BlockingCollection<object>? _events;

    /// <summary>Opens the session, and waits until it is ready.</summary>
    public void OpenShell()
    {
        _host = new Host(this);
        _pool = Wait(RunspacePool.OpenAsync(connect(), new() { Host = _host }));
        LoginScript?.Invoke(this);
    }

    public void CloseShell()
    {
        if (_pool is not null)
        {
            Wait(_pool.DisposeAsync().AsTask());
            _pool = null;
        }
    }

    /// <summary>Starts a command, when the text is the name of one, or a script. The caller reads the output, and terminates the command.</summary>
    /// <returns>The number of the command.</returns>
    public string RunCommand(string script, IReadOnlyDictionary<string, object?>? arguments = null)
    {
        // The values are what an application has: text, numbers, true and false, SecureString, NetworkCredential, or null.
        var pipeline = (HyperVClient.IsCommand(script) ? new PsPipeline().AddCommand(script) : PsPipeline.Script(script))
            .AddParameters(arguments ?? new Dictionary<string, object?>());
        var events = _events = new BlockingCollection<object>();
        var running = Wait(_pool!.StartAsync(pipeline));
        var id = running.Id.ToString().ToUpperInvariant();
        _commands[id] = new RunningCommand(running, events, Task.Run(ReadAsync));
        return id;

        async Task ReadAsync()
        {
            try
            {
                await foreach (var record in running.ReadAllAsync())
                {
                    events.Add(record);
                }
            }
            catch (Exception e)
            {
                events.Add(e);
            }

            events.CompleteAdding();
        }
    }

    /// <summary>Waits for something new of a command.</summary>
    public void Receive(string commandId, CommandOutput output)
    {
        output.HostCall = null;
        if (!_commands[commandId].Events.TryTake(out var next, Timeout.Infinite))
        {
            output.Done = true;
            return;
        }

        switch (next)
        {
            case OutputRecord record:
                output.Objects.Add(record.Value);
                break;
            case ErrorRecord record:
                output.Error = record.Error;
                break;
            case WarningRecord record:
                output.Warning += record.Warning.Message;
                break;
            case VerboseRecord record:
                output.Verbose += record.Verbose.Message;
                break;
            case DebugRecord record:
                output.Debug += record.Debug.Message;
                break;
            case PsHostCall call:
                output.HostCall = call;
                break;
            case PipelineFailedException { ErrorRecord: { } error }:
                output.Error = error;
                break;
            case Exception e:
                throw e;
        }
    }

    /// <summary>Runs a script to its end.</summary>
    public CommandOutput SendCommand(
        string script, IReadOnlyDictionary<string, object?>? arguments = null, bool nonInteractive = false)
    {
        var id = RunCommand(script, arguments);
        try
        {
            var output = new CommandOutput();
            while (!output.Done)
            {
                Receive(id, output);
                if (output.HostCall is { } call && nonInteractive)
                {
                    throw new UnexpectedPromptException(call);
                }
            }

            return output;
        }
        finally
        {
            TerminateCommand(id);
        }
    }

    public IReadOnlyList<PsValue> SendWmi(string query, string ns = "root\\cimv2") => SendCommand(
        "param([string] $Namespace, [string] $Query) Get-CimInstance -Namespace $Namespace -Query $Query",
        new Dictionary<string, object?> { ["Namespace"] = ns, ["Query"] = query },
        nonInteractive: true).Objects;

    /// <summary>Answers any call.</summary>
    public void SendHostCallResponse(PsValue? response) => _host!.Answer!.TrySetResult(response);

    /// <summary>Answers a prompt for several values.</summary>
    public void SendPromptResponse(Hashtable responses)
    {
        var table = PsDictionary.Hashtable();
        foreach (DictionaryEntry entry in responses)
        {
            table.Set((string)entry.Key, entry.Value switch
            {
                SecureString secret => PsSecureString.From(secret),
                string[] items => PsCollection.ArrayList(items.Select(i => (PsValue)i)),
                NetworkCredential credential => PsCredential.From(credential).ToValue(),
                var other => (PsValue)(string)other!,
            });
        }

        SendHostCallResponse(table);
    }

    /// <summary>Stops a command, if it still runs, and forgets it.</summary>
    public void TerminateCommand(string commandId)
    {
        if (_commands.TryRemove(commandId, out var command))
        {
            Wait(command.Pipeline.DisposeAsync().AsTask());
            Wait(command.Reading);
        }
    }

    public void Dispose() => CloseShell();

    private static void Wait(Task task) => task.GetAwaiter().GetResult();

    private static T Wait<T>(Task<T> task) => task.GetAwaiter().GetResult();
}
