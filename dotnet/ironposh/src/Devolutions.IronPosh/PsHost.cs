using System.Globalization;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>A field that <see cref="PsHost.PromptAsync"/> asks for: a parameter that is missing, mostly.</summary>
/// <param name="Name">The name, by which the answer goes back.</param>
public sealed record PsPromptField(string Name)
{
    /// <summary>What to show for it; the name when it is empty.</summary>
    public string? Label { get; init; }

    public string? HelpMessage { get; init; }

    /// <summary>
    /// The full name of the type: a <c>System.Security.SecureString</c> or
    /// <c>System.Management.Automation.PSCredential</c> is a secret, <c>System.String[]</c> a list.
    /// </summary>
    public string? TypeName { get; init; }

    public bool IsMandatory { get; init; }

    public PsValue? DefaultValue { get; init; }

    internal static PsPromptField Read(PsValue value) => new(value["name"]?.AsString() ?? "")
    {
        Label = value["label"]?.AsString(),
        HelpMessage = value["helpMessage"]?.AsString(),
        TypeName = value["parameterTypeFullName"]?.AsString() ?? value["parameterTypeName"]?.AsString(),
        IsMandatory = value["isMandatory"]?.AsBoolean() ?? false,
        DefaultValue = value["defaultValue"] is { IsNull: false } defaultValue ? defaultValue : null,
    };
}

/// <summary>A choice of <see cref="PsHost.PromptForChoiceAsync"/>.</summary>
/// <param name="Label">The text, with an <c>&amp;</c> before the letter that selects it.</param>
/// <param name="HelpMessage">What it does.</param>
public sealed record PsChoice(string Label, string? HelpMessage)
{
    internal static IReadOnlyList<PsChoice> ReadAll(PsValue value) => value is PsCollection choices
        ? [.. choices.Select<PsValue, PsChoice>(c => new(c["label"]?.AsString() ?? "", c["helpMessage"]?.AsString()))]
        : throw new PsrpException("the choices of a prompt are not in a list");
}

/// <summary>
/// The user interface of a session: what the server calls to write and to ask. Without a host, commands that ask fail on
/// the server, and what they write arrives as records anyway.
/// </summary>
/// <remarks>
/// <para>Override what the application can do. The rest answers with an error, which the script gets as an exception.</para>
/// <para>The calls of one pipeline come one at a time. The pipeline waits for the answer of those that return something, for
/// as long as it takes. When it ends before, the call is canceled; one that goes on all the same is left behind after two
/// seconds, and its answer is not used.</para>
/// </remarks>
public abstract class PsHost
{
    public virtual string Name => "IronPosh";

    public virtual Version Version => new(1, 0);

    public virtual Guid InstanceId { get; } = Guid.NewGuid();

    public virtual CultureInfo CurrentCulture => CultureInfo.CurrentCulture;

    public virtual CultureInfo CurrentUICulture => CultureInfo.CurrentUICulture;

    /// <summary>
    /// The console of the user interface; null when it has none. Its buffer's width is where <c>Out-String</c> cuts lines.
    /// Read when a pool is opened.
    /// </summary>
    public virtual PsHostDefaultData? Console => new();

    /// <summary>
    /// Any call of the server. This one gives it to the methods below; override it to see calls as they are.
    /// </summary>
    /// <param name="call">The method and its parameters.</param>
    /// <param name="cancellationToken">Canceled when the pipeline or the session ends.</param>
    /// <returns>What the method returned; null for nothing.</returns>
    /// <exception cref="NotSupportedException">The host does not have the method.</exception>
    public virtual async ValueTask<PsValue?> InvokeAsync(PsHostCall call, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(call);
        var p = new Parameters(call);
        switch (call.Method)
        {
            case PsHostMethod.GetName:
                return Name;
            case PsHostMethod.GetVersion:
                return Version;
            case PsHostMethod.GetInstanceId:
                return InstanceId;
            case PsHostMethod.GetCurrentCulture:
                return CurrentCulture.Name;
            case PsHostMethod.GetCurrentUICulture:
                return CurrentUICulture.Name;
            case PsHostMethod.SetShouldExit:
                SetShouldExit(p.Int32(0));
                return null;
            case PsHostMethod.NotifyBeginApplication or PsHostMethod.NotifyEndApplication:
                return null;
            case PsHostMethod.Write1:
                Write(p.Text(0), null, null);
                return null;
            case PsHostMethod.Write2:
                Write(p.Text(2), (ConsoleColor)p.Int32(0), (ConsoleColor)p.Int32(1));
                return null;
            case PsHostMethod.WriteLine1:
                WriteLine("", null, null);
                return null;
            case PsHostMethod.WriteLine2:
                WriteLine(p.Text(0), null, null);
                return null;
            case PsHostMethod.WriteLine3:
                WriteLine(p.Text(2), (ConsoleColor)p.Int32(0), (ConsoleColor)p.Int32(1));
                return null;
            case PsHostMethod.WriteErrorLine:
                WriteErrorLine(p.Text(0));
                return null;
            case PsHostMethod.WriteDebugLine:
                WriteDebugLine(p.Text(0));
                return null;
            case PsHostMethod.WriteVerboseLine:
                WriteVerboseLine(p.Text(0));
                return null;
            case PsHostMethod.WriteWarningLine:
                WriteWarningLine(p.Text(0));
                return null;
            case PsHostMethod.WriteProgress:
                WriteProgress(p.Value(0).AsInt64() ?? 0, PsProgressRecord.Read(p.Value(1)));
                return null;
            case PsHostMethod.ReadLine:
                return await ReadLineAsync(cancellationToken).ConfigureAwait(false);
            case PsHostMethod.ReadLineAsSecureString:
                return await ReadLineAsSecureStringAsync(cancellationToken).ConfigureAwait(false);
            case PsHostMethod.Prompt:
                var fields = p.Value(2) is PsCollection items
                    ? items.Select<PsValue, PsPromptField>(PsPromptField.Read).ToArray()
                    : throw new PsrpException("the fields of a prompt are not in a list");
                var answers = await PromptAsync(p.Text(0), p.Text(1), fields, cancellationToken).ConfigureAwait(false);
                var table = PsDictionary.Hashtable();
                foreach (var (name, value) in answers)
                {
                    table.Set(name, value);
                }

                return table;
            case PsHostMethod.PromptForCredential1 or PsHostMethod.PromptForCredential2:
                var credential = await PromptForCredentialAsync(
                    p.Text(0), p.Text(1), p.Text(2), p.Text(3), cancellationToken).ConfigureAwait(false);
                return credential?.ToValue() ?? PsValue.Null;
            case PsHostMethod.PromptForChoice:
                return await PromptForChoiceAsync(
                    p.Text(0), p.Text(1), PsChoice.ReadAll(p.Value(2)), p.Int32(3), cancellationToken).ConfigureAwait(false);
            case PsHostMethod.PromptForChoiceMultipleSelection:
                var selected = await PromptForChoicesAsync(
                    p.Text(0), p.Text(1), PsChoice.ReadAll(p.Value(2)),
                    p.Value(3) is PsCollection defaults ? [.. defaults.Select<PsValue, int>(d => d.AsInt32() ?? 0)] : [],
                    cancellationToken).ConfigureAwait(false);
                return PsCollection.ArrayList(selected.Select(s => (PsValue)s));
            default:
                throw NotSupported(call.Method);
        }
    }

    /// <summary>The script called <c>exit</c>.</summary>
    public virtual void SetShouldExit(int exitCode)
    {
    }

    /// <summary>
    /// <c>Write-Host -NoNewline</c>. The same text arrives as an <see cref="InformationRecord"/>, from PowerShell 5 on.
    /// </summary>
    public virtual void Write(string text, ConsoleColor? foreground, ConsoleColor? background)
    {
    }

    /// <summary><c>Write-Host</c>.</summary>
    /// <inheritdoc cref="Write"/>
    public virtual void WriteLine(string text, ConsoleColor? foreground, ConsoleColor? background) =>
        Write(text + "\n", foreground, background);

    public virtual void WriteErrorLine(string text)
    {
    }

    public virtual void WriteDebugLine(string text)
    {
    }

    public virtual void WriteVerboseLine(string text)
    {
    }

    public virtual void WriteWarningLine(string text)
    {
    }

    public virtual void WriteProgress(long sourceId, PsProgressRecord record)
    {
    }

    /// <summary><c>Read-Host</c>.</summary>
    public virtual ValueTask<string> ReadLineAsync(CancellationToken cancellationToken) =>
        throw NotSupported(PsHostMethod.ReadLine);

    /// <summary><c>Read-Host -AsSecureString</c>.</summary>
    public virtual ValueTask<PsSecureString> ReadLineAsSecureStringAsync(CancellationToken cancellationToken) =>
        throw NotSupported(PsHostMethod.ReadLineAsSecureString);

    /// <summary>Asks for several values, such as mandatory parameters that are missing.</summary>
    /// <returns>The values by the names of the fields.</returns>
    public virtual ValueTask<IReadOnlyDictionary<string, PsValue>> PromptAsync(
        string caption, string message, IReadOnlyList<PsPromptField> fields, CancellationToken cancellationToken) =>
        throw NotSupported(PsHostMethod.Prompt);

    /// <summary><c>Get-Credential</c>.</summary>
    /// <returns>The credential; null when the user gives none.</returns>
    public virtual ValueTask<PsCredential?> PromptForCredentialAsync(
        string caption, string message, string userName, string targetName, CancellationToken cancellationToken) =>
        throw NotSupported(PsHostMethod.PromptForCredential1);

    /// <summary>Asks to choose, such as whether to go on with <c>-Confirm</c>.</summary>
    /// <returns>The index of the choice.</returns>
    public virtual ValueTask<int> PromptForChoiceAsync(
        string caption, string message, IReadOnlyList<PsChoice> choices, int defaultChoice,
        CancellationToken cancellationToken) => throw NotSupported(PsHostMethod.PromptForChoice);

    /// <summary>Asks to choose any number of choices.</summary>
    /// <returns>The indexes of the choices.</returns>
    public virtual ValueTask<IReadOnlyList<int>> PromptForChoicesAsync(
        string caption, string message, IReadOnlyList<PsChoice> choices, IReadOnlyList<int> defaultChoices,
        CancellationToken cancellationToken) => throw NotSupported(PsHostMethod.PromptForChoiceMultipleSelection);

    private static NotSupportedException NotSupported(PsHostMethod method) => new($"the host does not support {method}");

    private readonly struct Parameters(PsHostCall call)
    {
        public PsValue Value(int index) => index < call.Parameters.Count
            ? call.Parameters[index]
            : throw new PsrpException($"the host call {call.Method} has only {call.Parameters.Count} parameters");

        public string Text(int index) => Value(index).ToString()!;

        public int Int32(int index) => Value(index).AsInt32()
            ?? throw new PsrpException($"parameter {index} of the host call {call.Method} is not an integer");
    }
}
