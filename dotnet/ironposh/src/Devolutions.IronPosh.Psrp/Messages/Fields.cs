namespace Devolutions.IronPosh.Psrp;

/// <summary>Reads the properties of messages, with errors that name them.</summary>
internal static class Fields
{
    /// <summary>A property that may be missing or <c>$null</c>.</summary>
    public static PsValue? Optional(this PsValue message, string name) =>
        message[name] is { IsNull: false } value ? value : null;

    public static PsValue Required(this PsValue message, string name) =>
        message[name] ?? throw new PsrpException($"a message has no {name}");

    public static int RequiredInt32(this PsValue message, string name) =>
        message.Required(name).AsInt32() ?? throw new PsrpException($"the {name} of a message is not an integer");

    public static long RequiredInt64(this PsValue message, string name) =>
        message.Required(name).AsInt64() ?? throw new PsrpException($"the {name} of a message is not an integer");

    public static string RequiredString(this PsValue message, string name) =>
        message.Required(name).AsString() ?? throw new PsrpException($"the {name} of a message is not a string");

    public static int? OptionalInt32(this PsValue message, string name) => message.Optional(name)?.AsInt32();

    public static bool OptionalBoolean(this PsValue message, string name) => message.Optional(name)?.AsBoolean() ?? false;

    /// <summary>A string, or the text of any other value.</summary>
    public static string? OptionalText(this PsValue message, string name) => message.Optional(name)?.ToString();

    public static DateTime? OptionalDateTime(this PsValue message, string name) =>
        message.Optional(name)?.ToClrValue() as DateTime?;

    /// <summary>The items of a collection, or the one value that is not in one.</summary>
    public static IReadOnlyList<PsValue> Items(this PsValue? value) => value switch
    {
        null or { IsNull: true } => [],
        PsCollection items => items,
        _ => [value],
    };

    public static Version RequiredVersion(this PsValue message, string name) =>
        message.Required(name) is PsPrimitive { Kind: PsPrimitiveKind.Version or PsPrimitiveKind.String, Text: { } text }
        && Version.TryParse(text, out var version)
            ? version
            : throw new PsrpException($"the {name} of a message is not a version");
}
