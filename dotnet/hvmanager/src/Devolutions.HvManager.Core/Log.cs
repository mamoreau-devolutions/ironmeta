using System.Diagnostics;

namespace Devolutions.HvManager.Core;

/// <summary>
/// The <c>warn!</c> and <c>debug!</c> of the Rust <c>tracing</c>: through <see cref="Trace"/>, which an application can
/// listen to. Never log a secret.
/// </summary>
internal static class Log
{
    private const string Category = "hvmanager";

    /// <summary>Something failed that the operation goes on without.</summary>
    public static void Warn(string message, Exception? error = null) =>
        Trace.TraceWarning(error is null ? $"{Category}: {message}" : $"{Category}: {message}: {error.Message}");

    /// <summary>A detail for whoever looks into a problem.</summary>
    public static void Debug(string message, Exception? error = null) =>
        Trace.WriteLine(error is null ? message : $"{message}: {error.Message}", Category);
}
