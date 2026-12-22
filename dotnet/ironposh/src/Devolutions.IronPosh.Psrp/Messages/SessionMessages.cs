namespace Devolutions.IronPosh.Psrp;

/// <summary>SESSION_CAPABILITY (MS-PSRP 2.2.2.1): the first message of each side.</summary>
/// <param name="ProtocolVersion">The version of the protocol.</param>
/// <param name="PSVersion">2.0, whatever the version of PowerShell.</param>
/// <param name="SerializationVersion">The version of CLIXML.</param>
public sealed record SessionCapability(Version ProtocolVersion, Version PSVersion, Version SerializationVersion) : IPsrpBody
{
    /// <summary>
    /// Version 2.3 of the protocol, that of Windows PowerShell 5 and PowerShell 7. A peer with 2.4 answers it with a
    /// session key when secure strings are sent, which 2.4 leaves out.
    /// </summary>
    public static SessionCapability Default { get; } = new(new(2, 3), new(2, 0), new(1, 1, 0, 1));

    public PsValue ToValue() => PsObject.Create(
        ("protocolversion", ProtocolVersion),
        ("PSVersion", PSVersion),
        ("SerializationVersion", SerializationVersion));

    /// <exception cref="PsrpException">A version is missing.</exception>
    public static SessionCapability Read(PsValue value) => new(
        value.RequiredVersion("protocolversion"),
        value.RequiredVersion("PSVersion"),
        value.RequiredVersion("SerializationVersion"));
}

/// <summary>How the threads of a pool are used (<c>PSThreadOptions</c>).</summary>
public enum PsThreadOptions
{
    Default = 0,
    UseNewThread = 1,
    ReuseThread = 2,
    UseCurrentThread = 3,
}

/// <summary>The COM apartment of threads.</summary>
public enum PsApartmentState
{
    Sta = 0,
    Mta = 1,
    Unknown = 2,
}

/// <summary>INIT_RUNSPACEPOOL (MS-PSRP 2.2.2.2).</summary>
/// <param name="MinRunspaces">The fewest runspaces.</param>
/// <param name="MaxRunspaces">The most: as many pipelines as can run at once.</param>
/// <param name="HostInfo">What the client's host is.</param>
/// <param name="ApplicationArguments">
/// What <c>$PSSenderInfo.ApplicationArguments</c> has on the server; null for nothing.
/// </param>
/// <param name="ThreadOptions">How threads are used.</param>
/// <param name="ApartmentState">The apartment of the threads.</param>
public sealed record InitRunspacePool(
    int MinRunspaces, int MaxRunspaces, PsHostInfo HostInfo, PsDictionary? ApplicationArguments = null,
    PsThreadOptions ThreadOptions = PsThreadOptions.Default,
    PsApartmentState ApartmentState = PsApartmentState.Unknown) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(
        ("MinRunspaces", MinRunspaces),
        ("MaxRunspaces", MaxRunspaces),
        ("PSThreadOptions", PsEnums.ThreadOptions(ThreadOptions)),
        ("ApartmentState", PsEnums.ApartmentState(ApartmentState)),
        ("HostInfo", HostInfo.ToValue()),
        ("ApplicationArguments", ApplicationArguments ?? PsValue.Null));

    /// <exception cref="PsrpException">A property is missing or of another type.</exception>
    public static InitRunspacePool Read(PsValue value)
    {
        var (min, max) = (value.RequiredInt32("MinRunspaces"), value.RequiredInt32("MaxRunspaces"));
        return min >= 1 && max >= min
            ? new InitRunspacePool(
                min,
                max,
                PsHostInfo.Read(value.Required("HostInfo")),
                value.Optional("ApplicationArguments") as PsDictionary,
                (PsThreadOptions)value.RequiredInt32("PSThreadOptions"),
                (PsApartmentState)value.RequiredInt32("ApartmentState"))
            : throw new PsrpException($"a pool cannot have {min} to {max} runspaces");
    }
}

/// <summary>CONNECT_RUNSPACEPOOL (MS-PSRP 2.2.2.28): to a session that was disconnected.</summary>
public sealed record ConnectRunspacePool(int? MinRunspaces = null, int? MaxRunspaces = null) : IPsrpBody
{
    public PsValue ToValue() => MinRunspaces is { } min && MaxRunspaces is { } max
        ? PsObject.Create(("MinRunspaces", min), ("MaxRunspaces", max))
        : "";

    public static ConnectRunspacePool Read(PsValue value) =>
        new(value.OptionalInt32("MinRunspaces"), value.OptionalInt32("MaxRunspaces"));
}

/// <summary>RUNSPACEPOOL_INIT_DATA (MS-PSRP 2.2.2.29): what a reconnected pool has.</summary>
public sealed record RunspacePoolInitData(int MinRunspaces, int MaxRunspaces) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(("MinRunspaces", MinRunspaces), ("MaxRunspaces", MaxRunspaces));

    public static RunspacePoolInitData Read(PsValue value) =>
        new(value.RequiredInt32("MinRunspaces"), value.RequiredInt32("MaxRunspaces"));
}

/// <summary>PUBLIC_KEY (MS-PSRP 2.2.2.3): see <see cref="SessionKeyExchange"/>.</summary>
public sealed record PublicKeyMessage(string PublicKey) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(("PublicKey", PublicKey));

    public static PublicKeyMessage Read(PsValue value) => new(value.RequiredString("PublicKey"));
}

/// <summary>ENCRYPTED_SESSION_KEY (MS-PSRP 2.2.2.4).</summary>
public sealed record EncryptedSessionKeyMessage(string EncryptedSessionKey) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(("EncryptedSessionKey", EncryptedSessionKey));

    public static EncryptedSessionKeyMessage Read(PsValue value) => new(value.RequiredString("EncryptedSessionKey"));
}

/// <summary>SET_MAX_RUNSPACES (MS-PSRP 2.2.2.6).</summary>
public sealed record SetMaxRunspaces(int MaxRunspaces, long CallId) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(("MaxRunspaces", MaxRunspaces), ("ci", CallId));

    public static SetMaxRunspaces Read(PsValue value) =>
        new(value.RequiredInt32("MaxRunspaces"), value.RequiredInt64("ci"));
}

/// <summary>SET_MIN_RUNSPACES (MS-PSRP 2.2.2.7).</summary>
public sealed record SetMinRunspaces(int MinRunspaces, long CallId) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(("MinRunspaces", MinRunspaces), ("ci", CallId));

    public static SetMinRunspaces Read(PsValue value) =>
        new(value.RequiredInt32("MinRunspaces"), value.RequiredInt64("ci"));
}

/// <summary>
/// A request with nothing but its number: GET_AVAILABLE_RUNSPACES (MS-PSRP 2.2.2.11) and RESET_RUNSPACE_STATE
/// (2.2.2.31).
/// </summary>
public sealed record RunspacePoolRequest(long CallId) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(("ci", CallId));

    public static RunspacePoolRequest Read(PsValue value) => new(value.RequiredInt64("ci"));
}

/// <summary>RUNSPACE_AVAILABILITY (MS-PSRP 2.2.2.8): the answer to the requests about runspaces.</summary>
/// <param name="Response">Whether it was done, or a number of runspaces.</param>
/// <param name="CallId">The number of the request.</param>
public sealed record RunspaceAvailability(PsValue Response, long CallId) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(("SetMinMaxRunspacesResponse", Response), ("ci", CallId));

    public static RunspaceAvailability Read(PsValue value) =>
        new(value.Required("SetMinMaxRunspacesResponse"), value.RequiredInt64("ci"));
}

/// <summary>The states of a pool (MS-PSRP 2.2.3.4).</summary>
public enum PsRunspacePoolState
{
    BeforeOpen = 0,
    Opening = 1,
    Opened = 2,
    Closed = 3,
    Closing = 4,
    Broken = 5,
    NegotiationSent = 6,
    NegotiationSucceeded = 7,
    Connecting = 8,
    Disconnected = 9,
}

/// <summary>RUNSPACEPOOL_STATE (MS-PSRP 2.2.2.9).</summary>
/// <param name="State">The state.</param>
/// <param name="Error">Why it is closed or broken.</param>
public sealed record RunspacePoolStateMessage(PsRunspacePoolState State, PsErrorRecord? Error = null) : IPsrpBody
{
    public PsValue ToValue()
    {
        var result = PsObject.Create(("RunspaceState", (int)State));
        if (Error is not null)
        {
            result.Properties.Set("ExceptionAsErrorRecord", Error.ToValue());
        }

        return result;
    }

    public static RunspacePoolStateMessage Read(PsValue value) => new(
        (PsRunspacePoolState)value.RequiredInt32("RunspaceState"),
        value.Optional("ExceptionAsErrorRecord") is { } error ? PsErrorRecord.Read(error) : null);
}

/// <summary>APPLICATION_PRIVATE_DATA (MS-PSRP 2.2.2.13): what the server tells about itself.</summary>
public sealed record ApplicationPrivateData(PsDictionary? Data) : IPsrpBody
{
    public PsValue ToValue() => PsObject.Create(("ApplicationPrivateData", Data ?? PsValue.Null));

    public static ApplicationPrivateData Read(PsValue value) =>
        new(value.Optional("ApplicationPrivateData") as PsDictionary);
}
