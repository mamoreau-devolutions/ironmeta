using Devolutions.IronPosh.Cli;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Cli;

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
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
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
    [InlineData("run 1 --secret a=NOTHING", "the environment has no NOTHING")]
    [InlineData("run 1 -c", "-c needs a value")]
    public async Task Wrong_command_lines_are_explained(string line, string expected = "Usage:")
    {
        var (code, output, error) = await RunAsync("", line.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal((2, ""), (code, output));
        Assert.Contains(expected, error, StringComparison.Ordinal);
        Assert.Contains("Usage: ironposh", error, StringComparison.Ordinal);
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
        Assert.StartsWith("Int32\nString\nTrue\nof the environment\n", output.Replace("shown\n", "", StringComparison.Ordinal));

        // What a script tells the host does not wait for its output.
        Assert.Contains("shown\n", output, StringComparison.Ordinal);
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
    }
}
