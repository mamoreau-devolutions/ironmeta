using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronWmi.Cli;

/// <summary>The standard output cannot be written to.</summary>
internal sealed class OutputException(IOException error) : Exception($"standard output: {error.Message}")
{
    /// <summary>Whether that is because nobody reads it any more.</summary>
    public bool IsClosed { get; } = StandardOutput.IsClosedPipe(error);
}

/// <summary>
/// The standard output. .NET ignores that nobody reads it any more (<c>| head</c>), so that a watch goes on for nothing:
/// here, writing to a closed pipe fails.
/// </summary>
internal static class StandardOutput
{
    private const int BrokenPipe = unchecked((int)0x8007006D);
    private const int NoData = unchecked((int)0x800700E8);
    private const int Epipe = 32;

    public static TextWriter Open()
    {
        if (!Console.IsOutputRedirected)
        {
            return Console.Out;
        }

        // The handle stays open: the process owns it.
        var handle = new SafeFileHandle(OperatingSystem.IsWindows() ? GetStdHandle(-11) : 1, ownsHandle: false);
        var stream = new FileStream(handle, FileAccess.Write, bufferSize: 0);
        return new StreamWriter(stream.CanSeek ? Console.OpenStandardOutput() : stream, new UTF8Encoding(false));
    }

    public static bool IsClosedPipe(IOException error) =>
        error.HResult is BrokenPipe or NoData || (!OperatingSystem.IsWindows() && error.HResult == Epipe);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetStdHandle(int handle);
}
