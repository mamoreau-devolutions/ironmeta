using System.Globalization;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

/// <summary>What went wrong: the variants of the Rust <c>HvError</c>.</summary>
public enum HvErrorKind
{
    /// <summary>Underlying WMI transport, authentication, or protocol error: the inner exception.</summary>
    Wmi,

    /// <summary>A Hyper-V WMI method returned a non-zero status code or failed job.</summary>
    OperationFailed,

    /// <summary>Requested object (VM, checkpoint, switch, controller, disk) was not found.</summary>
    NotFound,

    /// <summary>Stopped by the user, through a <see cref="Follower"/>.</summary>
    Cancelled,

    /// <summary>Invalid user input or unsupported configuration combination.</summary>
    InvalidInput,

    /// <summary>Local filesystem or configuration persistence error.</summary>
    Io,

    /// <summary>JSON serialization error for persisted server profiles or preferences.</summary>
    Json,

    /// <summary>TLS configuration error when connecting over WinRM HTTPS.</summary>
    Tls,

    /// <summary>The event log service of the host could not be read.</summary>
    EventLog,
}

/// <summary>
/// Structured error for Hyper-V host and virtual machine operations: the Rust <c>HvError</c>, whose variant is
/// <see cref="Kind"/>. The messages are those of Rust.
/// </summary>
/// <remarks>
/// The client throws this for what Hyper-V Manager itself decides (a failed method or job, a missing object, a cancellation,
/// bad input). Exceptions of <c>Devolutions.IronWmi</c>, of I/O and of JSON are not wrapped: they go through as they are,
/// like the <c>?</c> of Rust. <see cref="Wmi"/>, <see cref="Io"/> and <see cref="Json"/> wrap one where an error has to be
/// kept as a value. <see cref="HvErrors.IsGuestLocked"/> looks at either.
/// </remarks>
public sealed class HvException : Exception
{
    private HvException(HvErrorKind kind, string message, Exception? inner = null)
        : base(message, inner)
    {
        Kind = kind;
    }

    public HvException()
        : this(HvErrorKind.InvalidInput, "")
    {
    }

    public HvException(string message)
        : this(HvErrorKind.InvalidInput, message)
    {
    }

    public HvException(string message, Exception inner)
        : this(HvErrorKind.InvalidInput, message, inner)
    {
    }

    public HvErrorKind Kind { get; }

    /// <summary>The operation of <see cref="HvErrorKind.OperationFailed"/>.</summary>
    public string? Operation { get; private init; }

    /// <summary>The code of <see cref="HvErrorKind.OperationFailed"/>.</summary>
    public uint Code { get; private init; }

    /// <summary>The message of the host for <see cref="HvErrorKind.OperationFailed"/>, without the operation and code.</summary>
    public string? Detail { get; private init; }

    /// <summary>What was not found, for <see cref="HvErrorKind.NotFound"/>: "virtual machine", "checkpoint", ...</summary>
    public string? ObjectKind { get; private init; }

    /// <summary>The identifier that was not found, for <see cref="HvErrorKind.NotFound"/>.</summary>
    public string? Id { get; private init; }

    /// <summary>Whether a guest did not shut down or restart because someone is signed in and its screen is locked.</summary>
    public bool IsGuestLocked => HvErrors.IsGuestLocked(this);

    public static HvException Wmi(Exception inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        return new(HvErrorKind.Wmi, $"WMI error: {inner.Message}", inner);
    }

    public static HvException OperationFailed(string operation, uint code, string message) =>
        new(HvErrorKind.OperationFailed, string.Create(CultureInfo.InvariantCulture, $"{operation} failed (code {code}): {message}"))
        {
            Operation = operation,
            Code = code,
            Detail = message,
        };

    public static HvException NotFound(string kind, string id) =>
        new(HvErrorKind.NotFound, $"{kind} not found: {id}") { ObjectKind = kind, Id = id };

    public static HvException Cancelled() => new(HvErrorKind.Cancelled, "cancelled");

    public static HvException InvalidInput(string message) => new(HvErrorKind.InvalidInput, message);

    public static HvException Io(Exception inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        return new(HvErrorKind.Io, $"I/O error: {inner.Message}", inner);
    }

    public static HvException Json(Exception inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        return new(HvErrorKind.Json, $"serialization error: {inner.Message}", inner);
    }

    public static HvException Tls(string message) => new(HvErrorKind.Tls, $"TLS configuration error: {message}");

    public static HvException EventLog(string message) => new(HvErrorKind.EventLog, $"event log: {message}");
}

/// <summary>Questions on any exception of an operation, wrapped or not.</summary>
public static class HvErrors
{
    /// <summary>Whether a guest did not shut down or restart because someone is signed in and its screen is locked.</summary>
    public static bool IsGuestLocked(this Exception error)
    {
        for (var e = error; e is not null; e = e.InnerException)
        {
            if (e is VirtualMachineException { Problem: VirtualMachineProblem.Locked })
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Whether the user stopped the operation: <see cref="HvErrorKind.Cancelled"/> or a cancelled token.</summary>
    public static bool IsCancelled(this Exception error) =>
        error is HvException { Kind: HvErrorKind.Cancelled } or OperationCanceledException;
}
