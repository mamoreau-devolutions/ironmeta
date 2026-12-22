using System.Diagnostics;
using System.Text;
using Devolutions.IronWmi.Cli;
using Devolutions.IronWmi.Tests.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.Cli;

/// <summary>What a command did.</summary>
internal sealed record Outcome(int Code, string Output, string Error)
{
    /// <summary>The output of a command that succeeded.</summary>
    public string Succeeded()
    {
        Assert.True(Code == 0, Error);
        return Output;
    }

    public void Failed(string error, int code = 1)
    {
        Assert.Contains(error, Error, StringComparison.Ordinal);
        Assert.Equal(code, Code);
    }
}

/// <summary>Runs commands of <c>ironwmi</c>.</summary>
internal static class Commands
{
    /// <summary>For a command that does not end: the loopback interface can stall for seconds.</summary>
    public static readonly TimeSpan Patience = TimeSpan.FromMinutes(3);

    /// <summary>The account of the test servers, with NTLM.</summary>
    public static string[] Ntlm { get; } = ["-u", @"TEST\alice", "--auth", "ntlm"];

    /// <summary>Runs a command in this process.</summary>
    public static async Task<Outcome> RunAsync(
        IReadOnlyList<string> args,
        string? password = TestServer.Password,
        CancellationToken cancellationToken = default)
    {
        var (output, error) = (new StringWriter(), new StringWriter());
        var tool = new Tool
        {
            Output = output,
            Error = error,
            Variable = name => name == "IRONWMI_PASSWORD" ? password : null,
        };
        var code = await tool.RunAsync(args, cancellationToken).WaitAsync(Patience, CancellationToken.None);
        return new Outcome(code, output.ToString(), error.ToString());
    }

    /// <summary>Runs a command with a program.</summary>
    public static async Task<Outcome> RunProgramAsync(string program, IReadOnlyList<string> args, string password)
    {
        using var process = Process.Start(new ProcessStartInfo(program, args)
        {
            Environment = { ["IRONWMI_PASSWORD"] = password },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        })!;
        try
        {
            var (output, error) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
            await Task.WhenAll(output, error, process.WaitForExitAsync()).WaitAsync(Patience);
            return new Outcome(process.ExitCode, await output, await error);
        }
        catch (TimeoutException)
        {
            process.Kill();
            throw;
        }
    }

    /// <summary>The Rust tool: <c>cargo build -p ironwmi-cli</c>, <c>target/debug/ironwmi</c>.</summary>
    public static string RustTool()
    {
        var program = Environment.GetEnvironmentVariable("IRONWMI_TEST_RUST_CLI");
        Skip.If(string.IsNullOrEmpty(program), "IRONWMI_TEST_RUST_CLI is not set");
        return program!;
    }
}
