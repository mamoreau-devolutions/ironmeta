namespace Devolutions.IronPosh.Psrp;

/// <summary>The kinds of errors (<c>ErrorCategory</c>).</summary>
public enum PsErrorCategory
{
    NotSpecified = 0,
    OpenError = 1,
    CloseError = 2,
    DeviceError = 3,
    DeadlockDetected = 4,
    InvalidArgument = 5,
    InvalidData = 6,
    InvalidOperation = 7,
    InvalidResult = 8,
    InvalidType = 9,
    MetadataError = 10,
    NotImplemented = 11,
    NotInstalled = 12,
    ObjectNotFound = 13,
    OperationStopped = 14,
    OperationTimeout = 15,
    SyntaxError = 16,
    ParserError = 17,
    PermissionDenied = 18,
    ResourceBusy = 19,
    ResourceExists = 20,
    ResourceUnavailable = 21,
    ReadError = 22,
    WriteError = 23,
    FromStdErr = 24,
    SecurityError = 25,
    ProtocolError = 26,
    ConnectionError = 27,
    AuthenticationError = 28,
    LimitsExceeded = 29,
    QuotaExceeded = 30,
    NotEnabled = 31,
}

/// <summary>An error (MS-PSRP 2.2.3.15): <c>ErrorRecord</c>.</summary>
/// <param name="Message">What went wrong, for people.</param>
public sealed record PsErrorRecord(string Message)
{
    private static readonly string[] Types = ["System.Management.Automation.ErrorRecord", "System.Object"];

    /// <summary>The identifier of the error, such as <c>CommandNotFoundException</c>.</summary>
    public string? FullyQualifiedErrorId { get; init; }

    public PsErrorCategory Category { get; init; }

    /// <summary>The command, such as <c>Get-Item</c>.</summary>
    public string? CategoryActivity { get; init; }

    /// <summary>Mostly the name of the exception's type.</summary>
    public string? CategoryReason { get; init; }

    public string? CategoryTargetName { get; init; }

    public string? CategoryTargetType { get; init; }

    /// <summary>The line that PowerShell shows for the category.</summary>
    public string? CategoryMessage { get; init; }

    /// <summary>What to do about it.</summary>
    public string? RecommendedAction { get; init; }

    public string? ScriptStackTrace { get; init; }

    /// <summary>The object that the command was working on.</summary>
    public PsValue? TargetObject { get; init; }

    /// <summary>The exception, as an object of the names of its types and its properties.</summary>
    public PsValue? Exception { get; init; }

    /// <summary>The full name of the exception's type.</summary>
    public string? ExceptionType => (Exception as PsObject)?.TypeNames.FirstOrDefault();

    /// <summary>What command failed and where, when the server tells it.</summary>
    public PsInvocationInfo? InvocationInfo { get; init; }

    /// <summary>What was received; null for one made here.</summary>
    public PsValue? Value { get; init; }

    public PsValue ToValue()
    {
        var exception = Exception;
        if (exception is null)
        {
            // PowerShell makes its exception of these.
            var made = new PsObject
            {
                TypeNames = ["System.Management.Automation.RemoteException", "System.Exception", "System.Object"],
                DisplayText = Message,
            };
            made.Properties.SetAdapted("Message", Message);
            exception = made;
        }

        var result = PsObject.Create(
            ("Exception", exception),
            ("TargetObject", TargetObject ?? PsValue.Null),
            ("FullyQualifiedErrorId", FullyQualifiedErrorId ?? ""),
            ("InvocationInfo", InvocationInfo?.Value ?? PsValue.Null),
            ("ErrorCategory_Category", (int)Category),
            ("ErrorCategory_Activity", CategoryActivity ?? ""),
            ("ErrorCategory_Reason", CategoryReason ?? ""),
            ("ErrorCategory_TargetName", CategoryTargetName ?? ""),
            ("ErrorCategory_TargetType", CategoryTargetType ?? ""),
            ("ErrorCategory_Message", CategoryMessage ?? $"{Category}: (:) [], {CategoryReason}"),
            ("SerializeExtendedInfo", false));
        result.TypeNames = Types;
        result.DisplayText = Message;
        if (RecommendedAction is not null)
        {
            result.Properties.Set("ErrorDetails_Message", Message);
            result.Properties.Set("ErrorDetails_RecommendedAction", RecommendedAction);
        }

        if (ScriptStackTrace is not null)
        {
            result.Properties.Set("ErrorDetails_ScriptStackTrace", ScriptStackTrace);
        }

        return result;
    }

    /// <summary>
    /// Reads the value of an error message, of a state, or an error among the objects of the output. Anything is taken:
    /// at least its text is the message.
    /// </summary>
    public static PsErrorRecord Read(PsValue value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var exception = value.Optional("Exception");
        return new PsErrorRecord(
            value.OptionalText("ErrorDetails_Message")
            ?? exception?.OptionalText("Message")
            ?? value.OptionalText("Message")
            ?? value.ToString()!)
        {
            FullyQualifiedErrorId = value.OptionalText("FullyQualifiedErrorId"),
            Category = (PsErrorCategory)(value.OptionalInt32("ErrorCategory_Category") ?? 0),
            CategoryActivity = value.OptionalText("ErrorCategory_Activity"),
            CategoryReason = value.OptionalText("ErrorCategory_Reason"),
            CategoryTargetName = value.OptionalText("ErrorCategory_TargetName"),
            CategoryTargetType = value.OptionalText("ErrorCategory_TargetType"),
            CategoryMessage = value.OptionalText("ErrorCategory_Message"),
            RecommendedAction = value.OptionalText("ErrorDetails_RecommendedAction"),
            ScriptStackTrace = value.OptionalText("ErrorDetails_ScriptStackTrace"),
            TargetObject = value.Optional("TargetObject"),
            Exception = exception,
            InvocationInfo = PsInvocationInfo.Read(value),
            Value = value,
        };
    }

    /// <summary>
    /// The error as Windows PowerShell shows it: the message, the position in the script, the category and the
    /// identifier.
    /// </summary>
    public string Format()
    {
        List<string> lines = [Message.TrimEnd()];
        if (InvocationInfo?.PositionMessage is { Length: > 0 } position)
        {
            lines.Add(position.TrimEnd());
        }

        if (!string.IsNullOrEmpty(CategoryMessage))
        {
            lines.Add($"    + CategoryInfo          : {CategoryMessage}");
        }

        if (!string.IsNullOrEmpty(FullyQualifiedErrorId))
        {
            lines.Add($"    + FullyQualifiedErrorId : {FullyQualifiedErrorId}");
        }

        return string.Join(Environment.NewLine, lines);
    }

    public override string ToString() => Message;
}

/// <summary>What command made a record, and where it is in the script (MS-PSRP 2.2.3.15.1).</summary>
/// <param name="Value">What was received.</param>
public sealed record PsInvocationInfo(PsValue Value)
{
    /// <summary>The text of the position, as in <c>At line:1 char:1</c>, with the line of the script.</summary>
    public string? PositionMessage => Value.OptionalText("PositionMessage");

    public string? ScriptName => Value.OptionalText("ScriptName");

    public int? ScriptLineNumber => Value.OptionalInt32("ScriptLineNumber");

    public int? OffsetInLine => Value.OptionalInt32("OffsetInLine");

    /// <summary>The line of the script.</summary>
    public string? Line => Value.OptionalText("Line");

    /// <summary>The name the command was called by.</summary>
    public string? InvocationName => Value.OptionalText("InvocationName");

    /// <summary>
    /// The object of that name, or the properties that start with <c>InvocationInfo_</c>, which PowerShell sends when
    /// the client asked for them. Null when there is neither.
    /// </summary>
    internal static PsInvocationInfo? Read(PsValue record)
    {
        if (record.Optional("InvocationInfo") is { } value)
        {
            return new PsInvocationInfo(value);
        }

        const string Prefix = "InvocationInfo_";
        if (record is not PsObject o || !o.Properties.Any(p => p.Name.StartsWith(Prefix, StringComparison.Ordinal)))
        {
            return null;
        }

        var result = new PsObject();
        foreach (var property in o.Properties)
        {
            if (property.Name.StartsWith(Prefix, StringComparison.Ordinal))
            {
                result.Properties.Set(property.Name[Prefix.Length..], property.Value);
            }
        }

        return new PsInvocationInfo(result);
    }

    public override string ToString() => PositionMessage ?? InvocationName ?? "";
}

/// <summary>A verbose, debug or warning message (MS-PSRP 2.2.2.22 to 2.2.2.24).</summary>
public sealed record PsInformationalRecord(string Message) : IPsrpBody
{
    /// <summary>What command wrote it, when it was asked for with <see cref="PsStreamOptions"/>.</summary>
    public PsInvocationInfo? InvocationInfo { get; init; }

    public PsValue ToValue()
    {
        var result = PsObject.Create(
            ("InformationalRecord_Message", Message), ("InformationalRecord_SerializeInvocationInfo", false));
        result.TypeNames = ["System.Management.Automation.InformationalRecord", "System.Object"];
        result.DisplayText = Message;
        return result;
    }

    public static PsInformationalRecord Read(PsValue value) => new(
        value.OptionalText("InformationalRecord_Message") ?? value.OptionalText("Message") ?? value.ToString()!)
    {
        InvocationInfo = PsInvocationInfo.Read(value),
    };

    public override string ToString() => Message;
}

/// <summary>PROGRESS_RECORD (MS-PSRP 2.2.2.25).</summary>
/// <param name="ActivityId">The number of the activity, by which records replace earlier ones.</param>
/// <param name="Activity">What is being done.</param>
/// <param name="StatusDescription">How it stands.</param>
public sealed record PsProgressRecord(int ActivityId, string Activity, string? StatusDescription = null) : IPsrpBody
{
    /// <summary>The activity that this one is part of; -1 for none.</summary>
    public int ParentActivityId { get; init; } = -1;

    public string? CurrentOperation { get; init; }

    /// <summary>From 0 to 100; -1 when it is not known.</summary>
    public int PercentComplete { get; init; } = -1;

    /// <summary>-1 when it is not known.</summary>
    public int SecondsRemaining { get; init; } = -1;

    /// <summary>Whether the activity is over, and no longer shown.</summary>
    public bool IsCompleted { get; init; }

    public PsValue ToValue() => PsObject.Create(
        ("Activity", Activity),
        ("ActivityId", ActivityId),
        ("StatusDescription", (PsValue)StatusDescription),
        ("CurrentOperation", (PsValue)CurrentOperation),
        ("ParentActivityId", ParentActivityId),
        ("PercentComplete", PercentComplete),
        ("Type", PsEnums.ProgressType(IsCompleted)),
        ("SecondsRemaining", SecondsRemaining));

    /// <exception cref="PsrpException">It has no activity.</exception>
    public static PsProgressRecord Read(PsValue value) => new(
        value.RequiredInt32("ActivityId"), value.OptionalText("Activity") ?? "", value.OptionalText("StatusDescription"))
    {
        ParentActivityId = value.OptionalInt32("ParentActivityId") ?? -1,
        CurrentOperation = value.OptionalText("CurrentOperation"),
        PercentComplete = value.OptionalInt32("PercentComplete") ?? -1,
        SecondsRemaining = value.OptionalInt32("SecondsRemaining") ?? -1,
        IsCompleted = value.OptionalInt32("Type") == 1,
    };
}

/// <summary>INFORMATION_RECORD (MS-PSRP 2.2.2.26): what <c>Write-Information</c> and <c>Write-Host</c> write.</summary>
/// <param name="MessageData">The object that was written.</param>
public sealed record PsInformationRecord(PsValue MessageData) : IPsrpBody
{
    /// <summary>The tag of what <c>Write-Host</c> writes.</summary>
    public const string HostTag = "PSHOST";

    /// <summary>The command or the script.</summary>
    public string? Source { get; init; }

    public DateTime? TimeGenerated { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    public string? User { get; init; }

    public string? Computer { get; init; }

    public int? ProcessId { get; init; }

    /// <summary>The number the system has for the thread.</summary>
    public int? NativeThreadId { get; init; }

    /// <summary>The number .NET has for it.</summary>
    public int? ManagedThreadId { get; init; }

    /// <summary>Whether <c>Write-Host</c> wrote it. A host with a user interface was called for it as well.</summary>
    public bool IsFromHost => Tags.Contains(HostTag);

    /// <summary>For what <c>Write-Host -NoNewline</c> wrote.</summary>
    public bool NoNewLine => MessageData.OptionalBoolean("NoNewLine");

    /// <summary>The color <c>Write-Host</c> was given.</summary>
    public ConsoleColor? ForegroundColor => Color("ForegroundColor");

    /// <inheritdoc cref="ForegroundColor"/>
    public ConsoleColor? BackgroundColor => Color("BackgroundColor");

    /// <summary>PowerShell sends the name of the color.</summary>
    private ConsoleColor? Color(string property) => MessageData.Optional(property) switch
    {
        null => null,
        var value when value.AsInt32() is { } number => (ConsoleColor)number,
        var value => Enum.TryParse<ConsoleColor>(value.ToString(), ignoreCase: true, out var color) ? color : null,
    };

    public PsValue ToValue() => PsObject.Create(
        ("MessageData", MessageData),
        ("Source", (PsValue)Source),
        ("TimeGenerated", TimeGenerated is { } time ? time : PsValue.Null),
        ("Tags", PsCollection.ArrayList(Tags.Select(t => (PsValue)t))),
        ("User", (PsValue)User),
        ("Computer", (PsValue)Computer),
        ("ProcessId", Number(ProcessId)),
        ("NativeThreadId", Number(NativeThreadId)),
        ("ManagedThreadId", Number(ManagedThreadId)));

    private static PsValue Number(int? value) => value is { } number ? (uint)number : PsValue.Null;

    public static PsInformationRecord Read(PsValue value) => new(value["MessageData"] ?? PsValue.Null)
    {
        Source = value.OptionalText("Source"),
        TimeGenerated = value.OptionalDateTime("TimeGenerated"),
        Tags = [.. value.Optional("Tags").Items().Select(t => t.ToString()!)],
        User = value.OptionalText("User"),
        Computer = value.OptionalText("Computer"),
        ProcessId = value.OptionalInt32("ProcessId"),
        NativeThreadId = value.OptionalInt32("NativeThreadId"),
        ManagedThreadId = value.OptionalInt32("ManagedThreadId"),
    };

    /// <summary>The text of the object that was written.</summary>
    public override string ToString() => MessageData.OptionalText("Message") ?? MessageData.ToString()!;
}

/// <summary>USER_EVENT (MS-PSRP 2.2.2.12): an event that the session forwards.</summary>
/// <param name="EventIdentifier">The number of the event.</param>
/// <param name="SourceIdentifier">The name of the subscription.</param>
public sealed record PsUserEvent(int EventIdentifier, string SourceIdentifier) : IPsrpBody
{
    public DateTime? TimeGenerated { get; init; }

    public PsValue? Sender { get; init; }

    public PsValue? SourceArguments { get; init; }

    public PsValue? MessageData { get; init; }

    public string? ComputerName { get; init; }

    public Guid RunspaceId { get; init; }

    public PsValue ToValue() => PsObject.Create(
        ("PSEventArgs.EventIdentifier", EventIdentifier),
        ("PSEventArgs.SourceIdentifier", SourceIdentifier),
        ("PSEventArgs.TimeGenerated", TimeGenerated is { } time ? time : PsValue.Null),
        ("PSEventArgs.Sender", Sender ?? PsValue.Null),
        ("PSEventArgs.SourceArgs", SourceArguments ?? PsValue.Null),
        ("PSEventArgs.MessageData", MessageData ?? PsValue.Null),
        ("PSEventArgs.ComputerName", (PsValue)ComputerName),
        ("PSEventArgs.RunspaceId", RunspaceId));

    /// <exception cref="PsrpException">It has no identifier.</exception>
    public static PsUserEvent Read(PsValue value) =>
        new(value.RequiredInt32("PSEventArgs.EventIdentifier"), value.OptionalText("PSEventArgs.SourceIdentifier") ?? "")
        {
            TimeGenerated = value.OptionalDateTime("PSEventArgs.TimeGenerated"),
            Sender = value.Optional("PSEventArgs.Sender"),
            SourceArguments = value.Optional("PSEventArgs.SourceArgs"),
            MessageData = value.Optional("PSEventArgs.MessageData"),
            ComputerName = value.OptionalText("PSEventArgs.ComputerName"),
            RunspaceId = value.Optional("PSEventArgs.RunspaceId")?.ToClrValue() as Guid? ?? Guid.Empty,
        };
}

/// <summary>The states of a pipeline (<c>PSInvocationState</c>, MS-PSRP 2.2.3.5).</summary>
public enum PsPipelineState
{
    NotStarted = 0,
    Running = 1,
    Stopping = 2,
    Stopped = 3,
    Completed = 4,
    Failed = 5,
    Disconnected = 6,
}

/// <summary>PIPELINE_STATE (MS-PSRP 2.2.2.21).</summary>
/// <param name="State">The state.</param>
/// <param name="Error">Why it failed or was stopped.</param>
public sealed record PipelineStateMessage(PsPipelineState State, PsErrorRecord? Error = null) : IPsrpBody
{
    /// <summary>Whether nothing comes after it.</summary>
    public bool IsFinal => State is PsPipelineState.Stopped or PsPipelineState.Completed or PsPipelineState.Failed;

    public PsValue ToValue()
    {
        var result = PsObject.Create(("PipelineState", (int)State));
        if (Error is not null)
        {
            result.Properties.Set("ExceptionAsErrorRecord", Error.ToValue());
        }

        return result;
    }

    /// <exception cref="PsrpException">It has no state.</exception>
    public static PipelineStateMessage Read(PsValue value) => new(
        (PsPipelineState)value.RequiredInt32("PipelineState"),
        value.Optional("ExceptionAsErrorRecord") is { } error ? PsErrorRecord.Read(error) : null);
}
