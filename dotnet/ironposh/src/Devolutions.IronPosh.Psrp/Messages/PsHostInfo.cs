namespace Devolutions.IronPosh.Psrp;

/// <summary>A place in the buffer of a console.</summary>
public readonly record struct PsCoordinates(int X, int Y)
{
    public PsObject ToValue() => PsObject.Create(("x", X), ("y", Y));

    /// <exception cref="PsrpException">It is something else.</exception>
    public static PsCoordinates Read(PsValue value) => new(value.RequiredInt32("x"), value.RequiredInt32("y"));
}

/// <summary>A size in characters.</summary>
public readonly record struct PsSize(int Width, int Height)
{
    public PsObject ToValue() => PsObject.Create(("width", Width), ("height", Height));

    /// <exception cref="PsrpException">It is something else.</exception>
    public static PsSize Read(PsValue value) => new(value.RequiredInt32("width"), value.RequiredInt32("height"));
}

/// <summary>
/// What the console of the client's host is like (MS-PSRP 2.2.3.14), which the server knows without asking. The size of
/// the buffer is what <c>Out-String</c> and the formatting commands go by.
/// </summary>
public sealed record PsHostDefaultData
{
    private const string Color = "System.ConsoleColor";
    private const string Coordinates = "System.Management.Automation.Host.Coordinates";
    private const string Size = "System.Management.Automation.Host.Size";

    public ConsoleColor ForegroundColor { get; init; } = ConsoleColor.Gray;

    public ConsoleColor BackgroundColor { get; init; } = ConsoleColor.Black;

    public PsCoordinates CursorPosition { get; init; }

    public PsCoordinates WindowPosition { get; init; }

    public int CursorSize { get; init; } = 25;

    public PsSize BufferSize { get; init; } = new(120, 3000);

    public PsSize WindowSize { get; init; } = new(120, 50);

    public PsSize MaxWindowSize { get; init; } = new(120, 50);

    public PsSize MaxPhysicalWindowSize { get; init; } = new(120, 50);

    public string WindowTitle { get; init; } = "PowerShell";

    public PsObject ToValue()
    {
        var data = PsDictionary.Hashtable();
        Add(0, Color, (int)ForegroundColor);
        Add(1, Color, (int)BackgroundColor);
        Add(2, Coordinates, CursorPosition.ToValue());
        Add(3, Coordinates, WindowPosition.ToValue());
        Add(4, "System.Int32", CursorSize);
        Add(5, Size, BufferSize.ToValue());
        Add(6, Size, WindowSize.ToValue());
        Add(7, Size, MaxWindowSize.ToValue());
        Add(8, Size, MaxPhysicalWindowSize.ToValue());
        Add(9, "System.String", WindowTitle);
        return PsObject.Create(("data", data));

        void Add(int key, string type, PsValue value) =>
            data.Set(key, PsObject.Create(("T", type), ("V", value)));
    }

    /// <summary>What is missing has its default value.</summary>
    /// <exception cref="PsrpException">An entry is of another type.</exception>
    public static PsHostDefaultData Read(PsValue value)
    {
        var data = value.Optional("data") as PsDictionary ?? throw new PsrpException("the host data is not a dictionary");
        var result = new PsHostDefaultData();
        return result with
        {
            ForegroundColor = (ConsoleColor)(Entry(0)?.AsInt32() ?? (int)result.ForegroundColor),
            BackgroundColor = (ConsoleColor)(Entry(1)?.AsInt32() ?? (int)result.BackgroundColor),
            CursorPosition = Entry(2) is { } cursor ? PsCoordinates.Read(cursor) : default,
            WindowPosition = Entry(3) is { } window ? PsCoordinates.Read(window) : default,
            CursorSize = Entry(4)?.AsInt32() ?? result.CursorSize,
            BufferSize = Entry(5) is { } buffer ? PsSize.Read(buffer) : result.BufferSize,
            WindowSize = Entry(6) is { } size ? PsSize.Read(size) : result.WindowSize,
            MaxWindowSize = Entry(7) is { } max ? PsSize.Read(max) : result.MaxWindowSize,
            MaxPhysicalWindowSize = Entry(8) is { } physical ? PsSize.Read(physical) : result.MaxPhysicalWindowSize,
            WindowTitle = Entry(9)?.AsString() ?? result.WindowTitle,
        };

        PsValue? Entry(int key) => data[(PsValue)key]?.Optional("V");
    }
}

/// <summary>What the client's host is (MS-PSRP 2.2.3.14), so that the server only makes the calls it can answer.</summary>
/// <param name="Console">The console, for a host with a user interface (<c>$Host.UI.RawUI</c>).</param>
/// <param name="IsHostNull">Whether there is no host at all.</param>
/// <param name="IsUiNull">Whether the host has no user interface.</param>
/// <param name="IsRawUiNull">Whether the user interface has no console.</param>
/// <param name="UseRunspaceHost">For a pipeline: whether it uses the host of the pool.</param>
public sealed record PsHostInfo(
    PsHostDefaultData? Console, bool IsHostNull, bool IsUiNull, bool IsRawUiNull, bool UseRunspaceHost) : IPsrpBody
{
    /// <summary>No host.</summary>
    public static PsHostInfo None { get; } = new(null, true, true, true, false);

    /// <summary>For a pipeline: the host of the pool, whatever it is.</summary>
    public static PsHostInfo OfRunspacePool { get; } = new(null, true, true, true, true);

    /// <summary>A host with a user interface, which has a console when its data is given.</summary>
    public static PsHostInfo WithUi(PsHostDefaultData? console) => new(console, false, false, console is null, false);

    public PsValue ToValue()
    {
        var result = PsObject.Create(
            ("_isHostNull", IsHostNull),
            ("_isHostUINull", IsUiNull),
            ("_isHostRawUINull", IsRawUiNull),
            ("_useRunspaceHost", UseRunspaceHost));
        if (Console is not null)
        {
            result.Properties.Set("_hostDefaultData", Console.ToValue());
        }

        return result;
    }

    /// <exception cref="PsrpException">The host data is of another type.</exception>
    public static PsHostInfo Read(PsValue value) => new(
        value.Optional("_hostDefaultData") is { } data ? PsHostDefaultData.Read(data) : null,
        value.OptionalBoolean("_isHostNull"),
        value.OptionalBoolean("_isHostUINull"),
        value.OptionalBoolean("_isHostRawUINull"),
        value.OptionalBoolean("_useRunspaceHost"));
}
