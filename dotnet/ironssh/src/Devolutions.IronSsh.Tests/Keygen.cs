using System.Diagnostics;
using Xunit;

namespace Devolutions.IronSsh.Tests;

/// <summary>
/// OpenSSH's <c>ssh-keygen</c>, whose path is in <c>IRONSSH_TEST_SSH_KEYGEN</c>, in its own temporary folder.
/// </summary>
internal sealed class Keygen : IDisposable
{
    private readonly string _program = Live.Require("IRONSSH_TEST_SSH_KEYGEN");
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ironssh-keys-");

    public string GetPath(string name) => Path.Combine(_directory.FullName, name);

    public string Read(string name) => File.ReadAllText(Path.Combine(_directory.FullName, name));

    public void Write(string name, string text) => File.WriteAllText(Path.Combine(_directory.FullName, name), text);

    public string Run(params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(_program, arguments)
        {
            WorkingDirectory = _directory.FullName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
        })!;
        process.StandardInput.Close();
        var error = process.StandardError.ReadToEndAsync();
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, $"{string.Join(' ', arguments)}: {error.Result}");
        return output;
    }

    public void Dispose() => _directory.Delete(true);
}
