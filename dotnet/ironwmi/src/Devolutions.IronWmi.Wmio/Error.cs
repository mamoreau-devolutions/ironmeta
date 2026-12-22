using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary>The reason a decoding failed.</summary>
public enum DecodeErrorKind
{
    /// <summary>The input ended before the structure was complete; more input could let the decoding succeed.</summary>
    NotEnoughBytes,

    /// <summary>A field holds a value that is not allowed.</summary>
    InvalidField,

    /// <summary>A value is valid per the specification but not supported by this implementation.</summary>
    Unsupported,
}

/// <summary>Received bytes are not a valid WMI encoding.</summary>
public sealed class DecodeException : WireFormatException
{
    public DecodeException(DecodeErrorKind kind, string context, string? field, string message)
        : base(message)
    {
        Kind = kind;
        Context = context;
        Field = field;
    }

    /// <summary>Why the decoding failed.</summary>
    public DecodeErrorKind Kind { get; }

    /// <summary>The structure being decoded.</summary>
    public string Context { get; }

    /// <summary>The invalid field, for <see cref="DecodeErrorKind.InvalidField"/>.</summary>
    public string? Field { get; }

    /// <summary>Whether more input could let the decoding succeed.</summary>
    public bool IsIncomplete => Kind == DecodeErrorKind.NotEnoughBytes;

    internal static DecodeException NotEnoughBytes(string context, long received, long expected) =>
        new(DecodeErrorKind.NotEnoughBytes, context, null,
            $"[{context}] not enough bytes: received {received}, expected {expected}");

    internal static DecodeException InvalidField(string context, string field, string reason) =>
        new(DecodeErrorKind.InvalidField, context, field, $"[{context}] invalid `{field}`: {reason}");

    internal static DecodeException Unsupported(string context, string what) =>
        new(DecodeErrorKind.Unsupported, context, null, $"[{context}] unsupported: {what}");
}

/// <summary>An object cannot be encoded: it is inconsistent or out of the bounds of the encoding.</summary>
public sealed class EncodeException : Exception
{
    public EncodeException(string context, string field, string reason)
        : base($"[{context}] cannot encode `{field}`: {reason}")
    {
        Context = context;
        Field = field;
    }

    /// <summary>The structure being encoded.</summary>
    public string Context { get; }

    /// <summary>The field that cannot be encoded.</summary>
    public string Field { get; }
}
