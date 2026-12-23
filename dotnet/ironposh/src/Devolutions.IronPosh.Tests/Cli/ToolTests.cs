using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Cli;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Cli;

[Collection(RealPowerShell.Collection)]
public class ToolTests
{
    private static async Task<(int Code, string Output, string Error)> RunAsync(string input, params string[] args)
    {
        var (output, error) = (new StringWriter(), new StringWriter());
        var tool = new Tool
        {
            Input = new StringReader(input),
            Output = output,
            Error = error,
            Variable = name => name switch
            {
                "SECRET" => "of the environment",
                "IRONPOSH_PASSWORD" => TestShellServer.Password,
                _ => null,
            },
        };
        using var limit = new CancellationTokenSource(RealPowerShell.Limit);
        var code = await tool.RunAsync(args, limit.Token);
        return (code, output.ToString().ReplaceLineEndings("\n"), error.ToString().ReplaceLineEndings("\n"));
    }

    private static async Task<(int Code, string Output, string Error)> RunLocalAsync(string input, params string[] args)
    {
        var result = await RunAsync(input, [.. args, "--powershell", "pwsh"]);
        Skip.If(result.Code == 1 && result.Output.Length == 0 && result.Error.Contains("'pwsh'", StringComparison.Ordinal), "there is no pwsh");
        return result;
    }

    [Theory]
    [InlineData("")]
    [InlineData("--help")]
    [InlineData("run", "run needs a script")]
    [InlineData("walk 1", "unknown command walk 1")]
    [InlineData("run 1 --what", "unknown option --what")]
    [InlineData("run 1 a", "a is not a name=value")]
    [InlineData("run 1 -u me", "the options of a server need --computer")]
    [InlineData("run 1 -c server", "a server needs --user")]
    [InlineData("run 1 -c server:x -u me", "x is not a port")]
    [InlineData("run 1 -c server -u me --auth digest", "unknown authentication digest")]
    [InlineData("run 1 -c server -u me --sspi windows", "--sspi is one of auto, sspi-rs, system, not windows")]
    [InlineData("run 1 -c server -u me --auth credssp --sspi system", "credssp works with --sspi sspi-rs only")]
    [InlineData("run 1 --sspi system", "the options of a server need --computer")]
    [InlineData("run 1 --secret a=NOTHING", "the environment has no NOTHING")]
    [InlineData("run 1 -c", "-c needs a value")]
    public async Task Wrong_command_lines_are_explained(string line, string expected = "Usage:")
    {
        var (code, output, error) = await RunAsync("", line.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal((2, ""), (code, output));
        Assert.Contains(expected, error, StringComparison.Ordinal);
        Assert.Contains("Usage: ironposh", error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(SecurityBackend.Auto)]
    [InlineData(SecurityBackend.Auto, "--sspi", "auto")]
    [InlineData(SecurityBackend.Portable, "--sspi", "sspi-rs")]
    [InlineData(SecurityBackend.System, "--sspi", "system")]
    public void Security_library_is_chosen(SecurityBackend expected, params string[] options)
    {
        var arguments = Arguments.Parse(["run", "1", "-c", "server", "-u", "me", "-p", "password", .. options], _ => null);
        Assert.Equal(expected, arguments.Server!.Connection.Backend);
    }

    [SkippableFact]
    public async Task Runs_scripts_with_pwsh()
    {
        var (code, output, error) = await RunLocalAsync(
            "",
            "run",
            "param($a, $b, $c, [securestring] $s) $a.GetType().Name; $b.GetType().Name; $c; [Net.NetworkCredential]::new('', $s).Password; " +
            "Write-Warning careful; Write-Host shown; Write-Information note -InformationAction Continue; [pscustomobject]@{ Column = 7 }",
            "a=5", "b='5'", "c=$true", "--secret", "s=SECRET");
        Assert.Equal((0, "WARNING: careful\nINFO: note\n"), (code, error));
        Assert.StartsWith("Int32\nString\nTrue\nof the environment\nshown\nnote\n", output);
        Assert.Matches(@"Column\s*\n\s*-+\s*\n\s*7", output);

        (code, _, error) = await RunLocalAsync("", "run", "Get-Item /there/is/none; 'on'");
        Assert.Equal(1, code);
        Assert.Contains("/there/is/none", error.Replace('\\', '/'), StringComparison.Ordinal);
        Assert.Equal(1, (await RunLocalAsync("", "run", "throw 'x'")).Code);
        Assert.Equal(7, (await RunLocalAsync("", "run", "exit 7")).Code);
    }

    [SkippableFact]
    public async Task Shell_keeps_variables_and_answers_prompts_with_pwsh()
    {
        var (code, output, error) = await RunLocalAsync("$x = Read-Host\nthe answer\n\"<$x>\"\nthrow 'x'\n'after'\n", "shell", "--raw");
        Assert.Equal(0, code);
        Assert.Contains("<the answer>\n", output, StringComparison.Ordinal);
        Assert.Contains("after\n", output, StringComparison.Ordinal);
        Assert.Contains("x", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Runs_on_a_server()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(
            async (pipeline, _) => await pipeline.WriteAsync($"{pipeline.Text} of {pipeline.Command.Statements[0].Count}")));
        var target = $"127.0.0.1:{server.Listen()}";
        var (code, output, error) = await RunAsync("", "run", "hello", "-c", target, "-u", TestShellServer.User, "--auth", "basic", "--allow-cleartext");
        Assert.Equal((0, "hello of 2\n", ""), (code, output, error));

        (code, _, error) = await RunAsync(
            "", "run", "hello", "-c", target, "-u", TestShellServer.User, "-p", "wrong", "--auth", "basic", "--allow-cleartext");
        Assert.Equal(1, code);
        Assert.StartsWith("ironposh: ", error);

        // What the security library cannot do: Windows finds the KDC itself, and other systems do not have its library.
        (code, _, error) = await RunAsync(
            "", "run", "hello", "-c", target, "-u", TestShellServer.User, "--sspi", "system", "--kdc", "tcp://kdc.example.com");
        Assert.Equal(1, code);
        Assert.StartsWith("ironposh: ", error);
    }
}
