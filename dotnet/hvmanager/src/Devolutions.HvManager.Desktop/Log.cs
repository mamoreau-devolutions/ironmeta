using System.Diagnostics;

namespace Devolutions.HvManager.Desktop;

/// <summary>The <c>warn!</c> and <c>debug!</c> of the Rust <c>tracing</c>, like the one of the Core. Never log a secret.</summary>
internal static class Log
{
    private const string Category = "hvmanager";

    public static void Warn(string message, Exception? error = null) =>
        Trace.TraceWarning(error is null ? $"{Category}: {message}" : $"{Category}: {message}: {error.Message}");

    public static void Debug(string message, Exception? error = null) =>
        Trace.WriteLine(error is null ? message : $"{message}: {error.Message}", Category);
}
