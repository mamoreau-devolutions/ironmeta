using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// What to run: scripts and commands with their parameters, each of which gets the output of the one before it.
/// </summary>
/// <example>
/// <code>
/// new PsPipeline().AddCommand("Get-Process").AddParameter("Name", "pwsh").AddCommand("Stop-Process").AddSwitch("WhatIf")
/// </code>
/// </example>
/// <remarks>Parameters are sent as values: nothing in them is ever run, so there is nothing to escape.</remarks>
public sealed class PsPipeline
{
    private readonly List<List<PsCommand>> _statements = [[]];

    /// <summary>A pipeline of one script.</summary>
    public static PsPipeline Script(string script) => new PsPipeline().AddScript(script);

    /// <summary>A pipeline of one script, as <see cref="Script"/> makes.</summary>
    public static implicit operator PsPipeline(string script) => Script(script);

    /// <summary>The statements, with their commands.</summary>
    public IReadOnlyList<IReadOnlyList<PsCommand>> Statements => _statements;

    /// <summary>Whether the commands go to the history of the session.</summary>
    public bool AddToHistory { get; set; }

    /// <summary>For which records to tell what command made them.</summary>
    public PsStreamOptions StreamOptions { get; set; }

    /// <summary>Adds the name of a cmdlet, a function, a script file or a program.</summary>
    /// <param name="name">The name.</param>
    /// <param name="useLocalScope">For a script file: whether it has its own scope.</param>
    public PsPipeline AddCommand(string name, bool? useLocalScope = null) =>
        Add(new PsCommand(name) { UseLocalScope = useLocalScope });

    /// <summary>Adds a script. Its parameters are those of its <c>param</c> block.</summary>
    /// <param name="script">The text of the script.</param>
    /// <param name="useLocalScope">
    /// Whether it has its own scope. Without, variables and functions stay in the runspace for the next pipeline.
    /// </param>
    public PsPipeline AddScript(string script, bool? useLocalScope = null) =>
        Add(new PsCommand(script, IsScript: true) { UseLocalScope = useLocalScope });

    /// <summary>
    /// Adds a parameter to the last command, with any value that <see cref="PsValue.From"/> takes. A
    /// <see cref="System.Security.SecureString"/>, a <see cref="System.Net.NetworkCredential"/> and a
    /// <see cref="PsSecureString"/> travel encrypted.
    /// </summary>
    /// <exception cref="InvalidOperationException">There is no command yet.</exception>
    /// <exception cref="NotSupportedException">The value is of a type that has no CLIXML form.</exception>
    public PsPipeline AddParameter(string name, object? value)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        return Change(c => c with { Parameters = [.. c.Parameters, new(name, PsValue.From(value))] });
    }

    /// <summary>Adds several parameters.</summary>
    /// <inheritdoc cref="AddParameter"/>
    public PsPipeline AddParameters(IEnumerable<KeyValuePair<string, object?>> parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        foreach (var (name, value) in parameters)
        {
            AddParameter(name, value);
        }

        return this;
    }

    /// <summary>Adds a switch, as in <c>-Force</c>.</summary>
    /// <inheritdoc cref="AddParameter" path="/exception[@cref='InvalidOperationException']"/>
    public PsPipeline AddSwitch(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        return Change(c => c with { Parameters = [.. c.Parameters, new(name, true)] });
    }

    /// <summary>Adds a value without a name.</summary>
    /// <inheritdoc cref="AddParameter" path="/exception"/>
    public PsPipeline AddArgument(object? value) =>
        Change(c => c with { Parameters = [.. c.Parameters, new(null, PsValue.From(value))] });

    /// <summary>Sends the errors of the last command to the output, as <c>2&gt;&amp;1</c> does.</summary>
    /// <param name="mergeOtherStreams">Warnings, verbose, debug and information records too, as <c>*&gt;&amp;1</c>.</param>
    /// <inheritdoc cref="AddParameter" path="/exception[@cref='InvalidOperationException']"/>
    public PsPipeline MergeErrors(bool mergeOtherStreams = false) =>
        Change(c => c with { MergeErrors = true, MergeOtherStreams = mergeOtherStreams });

    /// <summary>
    /// Ends the statement: what is added next starts another one, as after a semicolon. The output of all is returned.
    /// </summary>
    /// <inheritdoc cref="AddParameter" path="/exception[@cref='InvalidOperationException']"/>
    public PsPipeline AddStatement()
    {
        _ = Last;
        _statements.Add([]);
        return this;
    }

    private PsCommand Last => _statements[^1] is [.., var last]
        ? last
        : throw new InvalidOperationException("add a command or a script first");

    private PsPipeline Add(PsCommand command)
    {
        ArgumentException.ThrowIfNullOrEmpty(command.Text);
        _statements[^1].Add(command);
        return this;
    }

    private PsPipeline Change(Func<PsCommand, PsCommand> change)
    {
        var last = Last;
        _statements[^1][^1] = change(last);
        return this;
    }

    /// <exception cref="InvalidOperationException">There is no command.</exception>
    internal CreatePipeline ToMessage(bool hasInput)
    {
        _ = Last;
        return new CreatePipeline([.. _statements.Select(s => s.ToArray())])
        {
            NoInput = !hasInput,
            AddToHistory = AddToHistory,
            StreamOptions = StreamOptions,
        };
    }

    /// <summary>The commands, without their parameters, which may be secrets.</summary>
    public override string ToString() => string.Join("; ", _statements.Select(s => string.Join(" | ", s.Select(c => c.Text))));
}
