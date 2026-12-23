namespace Devolutions.IronPosh.Psrp;

/// <summary>The methods of a host that the server can call (MS-PSRP 2.2.3.17).</summary>
public enum PsHostMethod
{
    GetName = 1,
    GetVersion = 2,
    GetInstanceId = 3,
    GetCurrentCulture = 4,
    GetCurrentUICulture = 5,
    SetShouldExit = 6,
    EnterNestedPrompt = 7,
    ExitNestedPrompt = 8,
    NotifyBeginApplication = 9,
    NotifyEndApplication = 10,
    ReadLine = 11,
    ReadLineAsSecureString = 12,
    Write1 = 13,
    Write2 = 14,
    WriteLine1 = 15,
    WriteLine2 = 16,
    WriteLine3 = 17,
    WriteErrorLine = 18,
    WriteDebugLine = 19,
    WriteProgress = 20,
    WriteVerboseLine = 21,
    WriteWarningLine = 22,
    Prompt = 23,
    PromptForCredential1 = 24,
    PromptForCredential2 = 25,
    PromptForChoice = 26,
    GetForegroundColor = 27,
    SetForegroundColor = 28,
    GetBackgroundColor = 29,
    SetBackgroundColor = 30,
    GetCursorPosition = 31,
    SetCursorPosition = 32,
    GetWindowPosition = 33,
    SetWindowPosition = 34,
    GetCursorSize = 35,
    SetCursorSize = 36,
    GetBufferSize = 37,
    SetBufferSize = 38,
    GetWindowSize = 39,
    SetWindowSize = 40,
    GetWindowTitle = 41,
    SetWindowTitle = 42,
    GetMaxWindowSize = 43,
    GetMaxPhysicalWindowSize = 44,
    GetKeyAvailable = 45,
    ReadKey = 46,
    FlushInputBuffer = 47,
    SetBufferContents1 = 48,
    SetBufferContents2 = 49,
    GetBufferContents = 50,
    ScrollBufferContents = 51,
    PushRunspace = 52,
    PopRunspace = 53,
    GetIsRunspacePushed = 54,
    GetRunspace = 55,
    PromptForChoiceMultipleSelection = 56,
}

/// <summary>RUNSPACEPOOL_HOST_CALL and PIPELINE_HOST_CALL (MS-PSRP 2.2.2.15 and 2.2.2.27).</summary>
/// <param name="CallId">The number of the call; -100 when the server waits for no answer.</param>
/// <param name="Method">The method.</param>
/// <param name="Parameters">Its parameters.</param>
public sealed record PsHostCall(long CallId, PsHostMethod Method, IReadOnlyList<PsValue> Parameters) : IPsrpBody
{
    /// <summary>The number of the calls that need no answer, because their methods return nothing.</summary>
    public const long NoResponse = -100;

    /// <summary>
    /// Whether the server waits for an answer. The method tells, as it does in PowerShell: one that returns something, or
    /// waits for the user.
    /// </summary>
    public bool NeedsResponse => CallId != NoResponse && Method switch
    {
        PsHostMethod.SetShouldExit or PsHostMethod.EnterNestedPrompt or PsHostMethod.ExitNestedPrompt
            or PsHostMethod.NotifyBeginApplication or PsHostMethod.NotifyEndApplication
            or (>= PsHostMethod.Write1 and <= PsHostMethod.WriteWarningLine)
            or PsHostMethod.SetForegroundColor or PsHostMethod.SetBackgroundColor or PsHostMethod.SetCursorPosition
            or PsHostMethod.SetWindowPosition or PsHostMethod.SetCursorSize or PsHostMethod.SetBufferSize
            or PsHostMethod.SetWindowSize or PsHostMethod.SetWindowTitle or PsHostMethod.FlushInputBuffer
            or PsHostMethod.SetBufferContents1 or PsHostMethod.SetBufferContents2
            or PsHostMethod.ScrollBufferContents or PsHostMethod.PushRunspace or PsHostMethod.PopRunspace => false,
        _ => true,
    };

    public PsValue ToValue() => PsObject.Create(
        ("ci", CallId), ("mi", PsEnums.HostMethod(Method)), ("mp", PsCollection.ArrayList(Parameters)));

    /// <exception cref="PsrpException">A property is missing or of another type.</exception>
    public static PsHostCall Read(PsValue value) => new(
        value.RequiredInt64("ci"), (PsHostMethod)value.RequiredInt32("mi"), value.Required("mp").Items());
}

/// <summary>RUNSPACEPOOL_HOST_RESPONSE and PIPELINE_HOST_RESPONSE (MS-PSRP 2.2.2.16 and 2.2.2.28).</summary>
/// <param name="CallId">The number of the call.</param>
/// <param name="Method">The method.</param>
/// <param name="Result">What it returned; null for nothing.</param>
/// <param name="Error">Why it failed.</param>
public sealed record PsHostResponse(
    long CallId, PsHostMethod Method, PsValue? Result = null, PsErrorRecord? Error = null) : IPsrpBody
{
    public PsValue ToValue()
    {
        var result = PsObject.Create(("ci", CallId), ("mi", PsEnums.HostMethod(Method)));
        if (Result is not null)
        {
            result.Properties.Set("mr", Result);
        }

        if (Error is not null)
        {
            result.Properties.Set("me", Error.ToValue());
        }

        return result;
    }

    /// <exception cref="PsrpException">A property is missing or of another type.</exception>
    public static PsHostResponse Read(PsValue value) => new(
        value.RequiredInt64("ci"),
        (PsHostMethod)value.RequiredInt32("mi"),
        value["mr"],
        value.Optional("me") is { } error ? PsErrorRecord.Read(error) : null);

    /// <summary>Not the result: the user may have typed a secret.</summary>
    public override string ToString() => $"{nameof(PsHostResponse)} {{ {Method} {CallId} }}";
}
