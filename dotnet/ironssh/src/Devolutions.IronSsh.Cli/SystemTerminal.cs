using System.Runtime.InteropServices;
using System.Text;

namespace Devolutions.IronSsh.Cli;

/// <summary>The console, read key by key: .NET has no portable access to the raw input.</summary>
internal sealed class SystemTerminal : ITerminal, IDisposable
{
    private const int StandardOutputHandle = -11;
    private const uint ProcessEscapes = 4;
    private const uint NoAutomaticReturn = 8;

    private readonly uint? _outputMode;

    private SystemTerminal()
    {
        // The console of Windows shows the escape sequences of the server only when it is told to.
        if (OperatingSystem.IsWindows() && GetConsoleMode(GetStdHandle(StandardOutputHandle), out var mode))
        {
            _outputMode = mode;
            SetConsoleMode(GetStdHandle(StandardOutputHandle), mode | ProcessEscapes);
        }
    }

    /// <summary>The terminal, or null when the input is not one.</summary>
    public static SystemTerminal? Open() => Console.IsInputRedirected ? null : new SystemTerminal();

    public string Type => Environment.GetEnvironmentVariable("TERM") is { Length: > 0 } type ? type : "xterm-256color";

    public (uint Columns, uint Rows) Size
    {
        get
        {
            try
            {
                return Console.IsOutputRedirected || Console.WindowWidth <= 0 || Console.WindowHeight <= 0
                    ? (80, 24)
                    : ((uint)Console.WindowWidth, (uint)Console.WindowHeight);
            }
            catch (IOException)
            {
                return (80, 24);
            }
        }
    }

    public string? Ask(string prompt, bool echo)
    {
        Console.Error.Write(prompt);
        if (echo)
        {
            return Console.ReadLine();
        }

        var text = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.Error.WriteLine();
                return text.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                text.Length = Math.Max(0, text.Length - 1);
            }
            else if (!char.IsControl(key.KeyChar))
            {
                text.Append(key.KeyChar);
            }
        }
    }

    public IDisposable EnterRawMode()
    {
        var before = Console.TreatControlCAsInput;
        Console.TreatControlCAsInput = true;
        var output = GetHandle();
        if (_outputMode is { } mode)
        {
            // A line feed of the server only goes down.
            SetConsoleMode(output, mode | ProcessEscapes | NoAutomaticReturn);
        }

        return new Restoring(() =>
        {
            Console.TreatControlCAsInput = before;
            if (_outputMode is { } mode)
            {
                SetConsoleMode(output, mode | ProcessEscapes);
            }
        });
    }

    public async ValueTask<byte[]> ReadKeysAsync(CancellationToken cancellationToken)
    {
        // A blocking read could not be given up.
        while (!Console.KeyAvailable)
        {
            await Task.Delay(10, cancellationToken);
        }

        var keys = new StringBuilder();
        while (Console.KeyAvailable && keys.Length < 4096)
        {
            keys.Append(Encode(Console.ReadKey(intercept: true)));
        }

        return Encoding.UTF8.GetBytes(keys.ToString());
    }

    /// <summary>What a key sends, as xterm does.</summary>
    internal static string Encode(ConsoleKeyInfo key)
    {
        var modifiers = 1
            + (key.Modifiers.HasFlag(ConsoleModifiers.Shift) ? 1 : 0)
            + (key.Modifiers.HasFlag(ConsoleModifiers.Alt) ? 2 : 0)
            + (key.Modifiers.HasFlag(ConsoleModifiers.Control) ? 4 : 0);
        var letter = key.Key switch
        {
            ConsoleKey.UpArrow => 'A',
            ConsoleKey.DownArrow => 'B',
            ConsoleKey.RightArrow => 'C',
            ConsoleKey.LeftArrow => 'D',
            ConsoleKey.End => 'F',
            ConsoleKey.Home => 'H',
            _ => '\0',
        };
        if (letter != '\0')
        {
            return modifiers == 1 ? $"\u001b[{letter}" : $"\u001b[1;{modifiers}{letter}";
        }

        var number = key.Key switch
        {
            ConsoleKey.Insert => 2,
            ConsoleKey.Delete => 3,
            ConsoleKey.PageUp => 5,
            ConsoleKey.PageDown => 6,
            ConsoleKey.F5 => 15,
            >= ConsoleKey.F6 and <= ConsoleKey.F10 => 17 + (key.Key - ConsoleKey.F6),
            ConsoleKey.F11 => 23,
            ConsoleKey.F12 => 24,
            _ => 0,
        };
        if (number != 0)
        {
            return modifiers == 1 ? $"\u001b[{number}~" : $"\u001b[{number};{modifiers}~";
        }

        if (key.Key is >= ConsoleKey.F1 and <= ConsoleKey.F4)
        {
            var function = (char)('P' + (key.Key - ConsoleKey.F1));
            return modifiers == 1 ? $"\u001bO{function}" : $"\u001b[1;{modifiers}{function}";
        }

        if (key.Key == ConsoleKey.Tab && key.Modifiers == ConsoleModifiers.Shift)
        {
            return "\u001b[Z";
        }

        // Terminals send DEL for the backspace key.
        var text = key.Key switch
        {
            ConsoleKey.Backspace => "\u007f",
            _ when key.KeyChar != '\0' => key.KeyChar.ToString(),
            ConsoleKey.Spacebar or ConsoleKey.D2 when key.Modifiers.HasFlag(ConsoleModifiers.Control) => "\0",
            _ => "",
        };

        // AltGr, which is Ctrl+Alt, only makes another character.
        var isAlt = key.Modifiers.HasFlag(ConsoleModifiers.Alt) && !key.Modifiers.HasFlag(ConsoleModifiers.Control);
        return isAlt && text.Length != 0 ? "\u001b" + text : text;
    }

    public void Dispose()
    {
        if (_outputMode is { } mode)
        {
            SetConsoleMode(GetHandle(), mode);
        }
    }

    private static nint GetHandle() => OperatingSystem.IsWindows() ? GetStdHandle(StandardOutputHandle) : 0;

    private sealed class Restoring(Action restore) : IDisposable
    {
        public void Dispose() => restore();
    }

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetStdHandle(int handle);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetConsoleMode(nint handle, out uint mode);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetConsoleMode(nint handle, uint mode);
}
