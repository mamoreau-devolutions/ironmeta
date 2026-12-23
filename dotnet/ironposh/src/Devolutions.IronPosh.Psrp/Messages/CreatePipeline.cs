namespace Devolutions.IronPosh.Psrp;

/// <summary>The streams a command's results go to (<c>PipelineResultTypes</c>).</summary>
[Flags]
public enum PsResultStreams
{
    None = 0,
    Output = 1,
    Error = 2,
    Warning = 3,
    Verbose = 4,
    Debug = 5,
    Information = 6,
    All = 7,
    Null = 8,
}

/// <summary>For which records the server tells what command made them (<c>RemoteStreamOptions</c>).</summary>
[Flags]
public enum PsStreamOptions
{
    None = 0,
    AddInvocationInfoToErrorRecord = 1,
    AddInvocationInfoToWarningRecord = 2,
    AddInvocationInfoToDebugRecord = 4,
    AddInvocationInfoToVerboseRecord = 8,
    AddInvocationInfo = 15,
}

/// <summary>A parameter of a command: one with only a value is an argument, one with only a name a switch.</summary>
public sealed record PsCommandParameter(string? Name, PsValue Value)
{
    internal PsObject ToValue() => PsObject.Create(("N", (PsValue)Name), ("V", Value));

    internal static PsCommandParameter Read(PsValue value) =>
        new(value.Optional("N")?.AsString(), value["V"] ?? PsValue.Null);

    /// <summary>Not the value, which may be a secret.</summary>
    public override string ToString() => $"{nameof(PsCommandParameter)} {{ {Name} }}";
}

/// <summary>A command of a pipeline (MS-PSRP 2.2.3.12): the name of one, or a script.</summary>
/// <param name="Text">The name or the script.</param>
/// <param name="IsScript">Whether it is a script.</param>
public sealed record PsCommand(string Text, bool IsScript = false)
{
    public IReadOnlyList<PsCommandParameter> Parameters { get; init; } = [];

    /// <summary>Whether a script has its own scope; null for what PowerShell does by default.</summary>
    public bool? UseLocalScope { get; init; }

    /// <summary>Whether errors go to the output, as <c>2&gt;&amp;1</c> does.</summary>
    public bool MergeErrors
    {
        get => ToResult != PsResultStreams.None || ErrorTo != PsResultStreams.None;
        init
        {
            MyResult = value ? PsResultStreams.Error : PsResultStreams.None;
            ToResult = ErrorTo = OutputIf(value);
        }
    }

    /// <summary>Whether warnings, verbose, debug and information records go to the output as well.</summary>
    public bool MergeOtherStreams
    {
        get => (WarningTo | VerboseTo | DebugTo | InformationTo) != PsResultStreams.None;
        init => WarningTo = VerboseTo = DebugTo = InformationTo = OutputIf(value);
    }

    /// <summary>
    /// Whether the errors of the commands before go into this one, as <c>MergeUnclaimedPreviousCommandResults</c> does.
    /// <c>Out-Default</c> is used with it.
    /// </summary>
    public bool MergePreviousResults
    {
        get => PreviousResults != PsResultStreams.None;
        init => PreviousResults = value ? PsResultStreams.Output | PsResultStreams.Error : PsResultStreams.None;
    }

    // As they came, for a proxy that writes the command again: other clients may merge some streams only, or drop one.
    private PsResultStreams MyResult { get; init; }

    private PsResultStreams ToResult { get; init; }

    private PsResultStreams PreviousResults { get; init; }

    private PsResultStreams ErrorTo { get; init; }

    private PsResultStreams WarningTo { get; init; }

    private PsResultStreams VerboseTo { get; init; }

    private PsResultStreams DebugTo { get; init; }

    private PsResultStreams InformationTo { get; init; }

    private static PsResultStreams OutputIf(bool isMerged) => isMerged ? PsResultStreams.Output : PsResultStreams.None;

    internal PsObject ToValue() => PsObject.Create(
        ("Cmd", Text),
        ("IsScript", IsScript),
        ("UseLocalScope", UseLocalScope is { } local ? local : PsValue.Null),
        ("MergeMyResult", PsEnums.ResultTypes(MyResult)),
        ("MergeToResult", PsEnums.ResultTypes(ToResult)),
        ("MergePreviousResults", PsEnums.ResultTypes(PreviousResults)),
        ("Args", PsCollection.ArrayList(Parameters.Select(p => (PsValue)p.ToValue()))),
        ("MergeError", PsEnums.ResultTypes(ErrorTo)),
        ("MergeWarning", PsEnums.ResultTypes(WarningTo)),
        ("MergeVerbose", PsEnums.ResultTypes(VerboseTo)),
        ("MergeDebug", PsEnums.ResultTypes(DebugTo)),
        ("MergeInformation", PsEnums.ResultTypes(InformationTo)));

    internal static PsCommand Read(PsValue value)
    {
        return new PsCommand(value.RequiredString("Cmd"), value.OptionalBoolean("IsScript"))
        {
            UseLocalScope = value.Optional("UseLocalScope")?.AsBoolean(),
            Parameters = [.. value.Optional("Args").Items().Select(PsCommandParameter.Read)],
            MyResult = Streams("MergeMyResult"),
            ToResult = Streams("MergeToResult"),
            PreviousResults = Streams("MergePreviousResults"),
            ErrorTo = Streams("MergeError"),
            WarningTo = Streams("MergeWarning"),
            VerboseTo = Streams("MergeVerbose"),
            DebugTo = Streams("MergeDebug"),
            InformationTo = Streams("MergeInformation"),
        };

        PsResultStreams Streams(string name) => (PsResultStreams)(value.OptionalInt32(name) ?? 0);
    }

    /// <summary>Not the values of the parameters, which may be secrets.</summary>
    public override string ToString() => $"{nameof(PsCommand)} {{ {Text} }}";
}

/// <summary>CREATE_PIPELINE (MS-PSRP 2.2.2.10).</summary>
/// <param name="Statements">
/// The statements, each with its commands, from the one that starts the pipeline. All but the last are run to their end
/// before the next.
/// </param>
public sealed record CreatePipeline(IReadOnlyList<IReadOnlyList<PsCommand>> Statements) : IPsrpBody
{
    /// <summary>Whether there is no input: otherwise the server waits for END_OF_PIPELINE_INPUT.</summary>
    public bool NoInput { get; init; } = true;

    /// <summary>Whether the commands go to the history of the session.</summary>
    public bool AddToHistory { get; init; }

    /// <summary>The text for the history, instead of the commands.</summary>
    public string? History { get; init; }

    /// <summary>Whether it runs inside one that waits for a host call or a debugger.</summary>
    public bool IsNested { get; init; }

    public PsApartmentState ApartmentState { get; init; } = PsApartmentState.Unknown;

    public PsStreamOptions StreamOptions { get; init; }

    public PsHostInfo HostInfo { get; init; } = PsHostInfo.OfRunspacePool;

    /// <summary>
    /// Whether what external programs write to their standard error becomes error records of the first command only.
    /// PowerShell's own API sets it.
    /// </summary>
    public bool RedirectShellErrorOutputPipe { get; init; } = true;

    public PsValue ToValue()
    {
        var pipeline = PsObject.Create(
            ("IsNested", IsNested),
            ("Cmds", Commands(Statements[0])),
            ("History", (PsValue)History),
            ("RedirectShellErrorOutputPipe", RedirectShellErrorOutputPipe));
        if (Statements.Count > 1)
        {
            pipeline.Properties.Set(
                "ExtraCmds",
                PsCollection.ArrayList(
                    Statements.Select(s => (PsValue)PsObject.Create(("Cmds", Commands(s))))));
        }

        return PsObject.Create(
            ("NoInput", NoInput),
            ("ApartmentState", PsEnums.ApartmentState(ApartmentState)),
            ("RemoteStreamOptions", PsEnums.StreamOptions(StreamOptions)),
            ("AddToHistory", AddToHistory),
            ("HostInfo", HostInfo.ToValue()),
            ("PowerShell", pipeline),
            ("IsNested", IsNested));
    }

    /// <exception cref="PsrpException">A property is missing or of another type.</exception>
    public static CreatePipeline Read(PsValue value)
    {
        var pipeline = value.Required("PowerShell");
        var extra = pipeline.Optional("ExtraCmds").Items();
        IReadOnlyList<IReadOnlyList<PsCommand>> statements = extra.Count > 0
            ? [.. extra.Select(e => Read(e.Required("Cmds")))]
            : [Read(pipeline.Required("Cmds"))];
        return new CreatePipeline(statements)
        {
            NoInput = value.OptionalBoolean("NoInput"),
            AddToHistory = value.OptionalBoolean("AddToHistory"),
            History = pipeline.Optional("History")?.AsString(),
            IsNested = value.OptionalBoolean("IsNested"),
            ApartmentState = (PsApartmentState)(value.OptionalInt32("ApartmentState") ?? (int)PsApartmentState.Unknown),
            StreamOptions = (PsStreamOptions)(value.OptionalInt32("RemoteStreamOptions") ?? 0),
            HostInfo = value.Optional("HostInfo") is { } host ? PsHostInfo.Read(host) : PsHostInfo.OfRunspacePool,
            RedirectShellErrorOutputPipe = pipeline.OptionalBoolean("RedirectShellErrorOutputPipe"),
        };

        static IReadOnlyList<PsCommand> Read(PsValue commands) => [.. commands.Items().Select(PsCommand.Read)];
    }

    private static PsCollection Commands(IEnumerable<PsCommand> commands) =>
        PsCollection.ArrayList(commands.Select(c => (PsValue)c.ToValue()));
}

/// <summary>The kinds of commands (<c>CommandTypes</c>).</summary>
[Flags]
public enum PsCommandTypes
{
    Alias = 0x01,
    Function = 0x02,
    Filter = 0x04,
    Cmdlet = 0x08,
    ExternalScript = 0x10,
    Application = 0x20,
    Script = 0x40,
    Configuration = 0x100,
    All = 0x17F,
}

/// <summary>GET_COMMAND_METADATA (MS-PSRP 2.2.2.14): the commands of a session, for making proxies of them.</summary>
/// <param name="Names">The names, or patterns.</param>
public sealed record GetCommandMetadata(IReadOnlyList<string> Names) : IPsrpBody
{
    private static readonly string[] StringArray = ["System.String[]", "System.Array", "System.Object"];

    public PsCommandTypes Types { get; init; } = PsCommandTypes.All;

    /// <summary>The modules; null for all.</summary>
    public IReadOnlyList<string>? Modules { get; init; }

    /// <summary>The arguments for which dynamic parameters are made; null for none.</summary>
    public IReadOnlyList<PsValue>? Arguments { get; init; }

    public PsValue ToValue() => PsObject.Create(
        ("Name", Strings(Names)),
        ("CommandType", PsEnums.CommandTypes(Types)),
        ("Namespace", Modules is null ? PsValue.Null : Strings(Modules)),
        ("ArgumentList", Arguments is null ? PsValue.Null : PsCollection.Array(Arguments)));

    /// <exception cref="PsrpException">A property is missing or of another type.</exception>
    public static GetCommandMetadata Read(PsValue value) => new([.. value.Required("Name").Items().Select(Text)])
    {
        Types = (PsCommandTypes)value.RequiredInt32("CommandType"),
        Modules = value.Optional("Namespace") is { } modules ? [.. modules.Items().Select(Text)] : null,
        Arguments = value.Optional("ArgumentList")?.Items(),
    };

    private static string Text(PsValue value) =>
        value.AsString() ?? throw new PsrpException("the name of a command or a module is not a string");

    private static PsCollection Strings(IEnumerable<string> items) =>
        PsCollection.Create(StringArray, items.Select(i => (PsValue)i));
}
