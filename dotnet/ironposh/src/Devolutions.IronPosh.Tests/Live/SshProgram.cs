using System.ComponentModel;
using System.Diagnostics;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>
/// The <c>ssh</c> program of this computer, whose standard streams are those of a subsystem of the server: an SSH
/// connection for tests that does not need a library.
/// </summary>
internal sealed class SshProgram : IAsyncDisposable
{
    private readonly Process _process;
    private readonly string _folder;

    private SshProgram(Process process, string folder)
    {
        _process = process;
        _folder = folder;
        Errors = process.StandardError.ReadToEndAsync();
    }

    public Stream Output => _process.StandardOutput.BaseStream;

    public Stream Input => _process.StandardInput.BaseStream;

    /// <summary>What it says itself, once it has ended.</summary>
    public Task<string> Errors { get; }

    /// <param name="server">The name of the server.</param>
    /// <param name="user">The user, <c>DOMAIN\user</c> or the name alone.</param>
    /// <param name="passwordVariable">The variable with the password: it is never written anywhere.</param>
    /// <param name="subsystem">The subsystem.</param>
    public static SshProgram Start(string server, string user, string passwordVariable, string subsystem)
    {
        // It asks a program for the password.
        var folder = Directory.CreateTempSubdirectory("ironposh-ssh-").FullName;
        var ask = Path.Combine(folder, OperatingSystem.IsWindows() ? "ask.cmd" : "ask.sh");
        File.WriteAllText(ask, OperatingSystem.IsWindows()
            ? $"@powershell -NoProfile -Command \"[Console]::Out.Write($env:{passwordVariable})\"\r\n"
            : $"#!/bin/sh\nprintf '%s\\n' \"${passwordVariable}\"\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(ask, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        // The program refuses a backslash; servers on Windows know this form as well.
        var parts = user.Split('\\', 2);
        var name = parts.Length == 2 ? $"{parts[1]}@{parts[0]}" : user;
        var windows = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh.exe");
        var info = new ProcessStartInfo(OperatingSystem.IsWindows() ? windows : "ssh",
        [
            "-T", "-o", "StrictHostKeyChecking=accept-new", "-o", $"UserKnownHostsFile={Path.Combine(folder, "hosts")}",
            "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=20",
            "-l", name, "-s", server, subsystem,
        ])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        info.Environment["SSH_ASKPASS"] = ask;
        info.Environment["SSH_ASKPASS_REQUIRE"] = "force";
        info.Environment["DISPLAY"] = "none";
        try
        {
            return new SshProgram(Process.Start(info)!, folder);
        }
        catch (Win32Exception)
        {
            Directory.Delete(folder, recursive: true);
            throw new SkipException("there is no ssh");
        }
    }

    /// <summary>Drops the connection.</summary>
    public void Kill() => _process.Kill(entireProcessTree: true);

    public async ValueTask DisposeAsync()
    {
        if (!_process.HasExited)
        {
            Kill();
        }

        await _process.WaitForExitAsync();
        await Errors;
        _process.Dispose();
        Directory.Delete(_folder, recursive: true);
    }
}
