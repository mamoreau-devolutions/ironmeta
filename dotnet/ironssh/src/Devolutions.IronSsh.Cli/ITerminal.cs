namespace Devolutions.IronSsh.Cli;

/// <summary>The terminal of the user.</summary>
internal interface ITerminal
{
    (uint Columns, uint Rows) Size { get; }

    /// <summary>What <c>TERM</c> is for the server.</summary>
    string Type { get; }

    /// <summary>Asks for a line; what is typed shows only with <paramref name="echo"/>. Null at the end of the input.</summary>
    string? Ask(string prompt, bool echo);

    /// <summary>Gives each key to the server as it is typed, until this is disposed of.</summary>
    IDisposable EnterRawMode();

    /// <summary>Waits for keys in raw mode, and gives what they send.</summary>
    ValueTask<byte[]> ReadKeysAsync(CancellationToken cancellationToken);
}
