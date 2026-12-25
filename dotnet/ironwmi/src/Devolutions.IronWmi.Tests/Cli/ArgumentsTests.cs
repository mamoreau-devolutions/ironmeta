using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Cli;
using Devolutions.IronWmi.Pdu;
using Xunit;
using static Devolutions.IronWmi.Tests.Cli.Commands;

namespace Devolutions.IronWmi.Tests.Cli;

public class ArgumentsTests
{
    private static Arguments Parse(params string[] args) => Arguments.Parse(args, _ => null);

    [Fact]
    public void Options()
    {
        var args = Parse(
            "query", "host", "SELECT * FROM X", "-u", @"D\u", "-p", "pw", "-t", "HTTPS", "--insecure", "--timeout", "300",
            "--auth", "ntlm", "--count", "3", "-n", @"root\x", "--role", "R");
        Assert.Equal(Transport.Https, args.Transport);
        Assert.Equal(["SELECT * FROM X"], args.Rest);
        Assert.Equal(("u", "pw", "D"), (args.Credential!.UserName, args.Credential.Password, args.Credential.Domain));
        Assert.Equal((300UL, 3UL), (args.Timeout, args.Count));
        Assert.Equal((SecurityPackage.Ntlm, @"root\x", "R"), (args.Package, args.Namespace, args.Association.Role));

        // The password comes from the environment, unless it is given; without a domain, the user name stays whole.
        Assert.Equal("env", Arguments.Parse(["class", "h", "-u", "u@R"], _ => "env").Credential!.Password);
        args = Arguments.Parse(["class", "h", "-u", "u@R", "-p", "-x"], _ => "env");
        Assert.Equal(("u@R", "-x", ""), (args.Credential!.UserName, args.Credential.Password, args.Credential.Domain));

        // identify is for WinRM, and needs no credentials.
        args = Parse("identify", "h");
        Assert.Equal((Transport.WinRm, null), (args.Transport, args.Credential));
    }

    [Theory]
    [InlineData(SecurityBackend.Auto)]
    [InlineData(SecurityBackend.Auto, "--sspi", "auto")]
    [InlineData(SecurityBackend.Portable, "--sspi", "SSPI-RS")]
    [InlineData(SecurityBackend.System, "--sspi", "system")]
    public void SecurityLibrary(SecurityBackend expected, params string[] options)
    {
        var args = Parse(["query", "h", "-u", "u", "-p", "p", "-t", "winrm", .. options]);
        Assert.Equal(expected, Connections.WinRm(args, TextWriter.Null).Backend);
        Assert.Equal(expected, Connections.Dcom(args, TextWriter.Null).Backend);
    }

    [Fact]
    public void TheCurrentUser()
    {
        var args = Parse("query", "h", "--sspi", "system");
        var (dcom, winRm) = (Connections.Dcom(args, TextWriter.Null), Connections.WinRm(args, TextWriter.Null));
        Assert.True(dcom is { UseCurrentUser: true, Credential: null, Backend: SecurityBackend.System });
        Assert.True(winRm is { UseCurrentUser: true, Credential: null, Backend: SecurityBackend.System });
    }

    [Fact]
    public void Context()
    {
        var args = Parse(
            "query", "h", "-u", "u", "-p", "p", "--arch", "64", "--context", "Tag='7'", "--context",
            "__PROVIDERArchitecture=32");
        Assert.Equal(
            [
                ("__RequiredArchitecture", new ContextValue.Bool(true)),
                ("Tag", new ContextValue.Bstr("7")),
                ("__PROVIDERArchitecture", new ContextValue.I4(32)),
            ],
            args.Context);
    }

    [Fact]
    public void ContextArrays()
    {
        var args = Parse(
            "query", "h", "-u", "u", "-p", "p", "--context", "LocalPort=@('51433','51434')", "--context", "Ids=@(1, 2)");
        Assert.Equal(
            [
                ("LocalPort", ContextValue.Strings("51433", "51434")),
                ("Ids", new ContextValue.Array([new ContextValue.I4(1), new ContextValue.I4(2)])),
            ],
            args.Context);
    }

    [Theory]
    [InlineData("no command")]
    [InlineData("no host", "query")]
    [InlineData("--user is required", "query", "h")]
    [InlineData("--password or $IRONWMI_PASSWORD is required", "query", "h", "-u", "u")]
    [InlineData("--password needs --user", "query", "h", "-p", "p")]
    [InlineData("--password needs --user", "query", "h", "-p", "p", "--sspi", "system")]
    [InlineData("--user is empty", "query", "h", "-u", "", "-p", "p", "--sspi", "system")]
    [InlineData("--user needs a value", "query", "h", "--user")]
    [InlineData("unknown option --frobnicate", "query", "h", "--frobnicate")]
    [InlineData("unknown transport smoke", "query", "h", "-t", "Smoke")]
    [InlineData("unknown authentication package basic", "query", "h", "--auth", "basic")]
    [InlineData("credssp always negotiates", "query", "h", "-t", "credssp", "--auth", "kerberos")]
    [InlineData("credssp works with --sspi sspi-rs only", "query", "h", "-t", "credssp", "--sspi", "system")]
    [InlineData("--sspi is one of auto, sspi-rs, system, not windows", "query", "h", "--sspi", "windows")]
    [InlineData("--timeout needs a number of seconds", "query", "h", "--timeout", "0")]
    [InlineData("--count needs a number", "watch", "h", "--count", "-1")]
    [InlineData("--arch is 32 or 64, not 16", "query", "h", "--arch", "16")]
    [InlineData("--context Big: 5000000000 does not fit in 32 bits", "query", "h", "--context", "Big=5000000000")]
    [InlineData("--context A: an array holds one or more values of one type", "query", "h", "--context", "A=@()")]
    [InlineData("--context A: an array holds one or more values of one type", "query", "h", "--context", "A=@(1,'x')")]
    [InlineData("no-such-file: ", "query", "h", "--ca", "no-such-file")]
    [InlineData("no-such-file: ", "query", "h", "--kdc-ca", "no-such-file")]
    public async Task WrongCommandLines(string error, params string[] args)
    {
        var outcome = await RunAsync(args, password: null);
        outcome.Failed($"ironwmi: {error}", 2);
        Assert.EndsWith($"\n\n{Arguments.Usage}", outcome.Error, StringComparison.Ordinal);
        Assert.Empty(outcome.Output);
    }

    /// <summary>What may be a password stays out of the errors, which a script may log.</summary>
    [Theory]
    [InlineData("unknown option --password...", "query", "h", "--password=secret")]
    [InlineData("unknown option -p...", "query", "h", "-psecret")]
    [InlineData("unknown option -p...", "query", "h", "-p=secret")]
    [InlineData("expected name=value", "query", "h", "--context", "secret")]
    [InlineData("unknown command", "-u", "u", "-p", "my", "secret", "query", "h")]
    [InlineData("too many arguments: one with spaces needs quotes", "query", "h", "secret", "*", "-u", "u", "-p", "p")]
    [InlineData("too many arguments: one with spaces needs quotes", "shares", "h", "secret", "-u", "u", "-p", "p")]
    public async Task ErrorsDoNotShowWhatWasMistyped(string error, params string[] args)
    {
        var outcome = await RunAsync(args, password: null);
        Assert.Equal($"ironwmi: {error}", outcome.Error.Split('\n')[0]);
        Assert.DoesNotContain("secret", outcome.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void ErrorsOfValuesAndPathsDoNotShowThem()
    {
        Assert.Equal("expected name=value", Assert.Throws<FormatException>(() => Syntax.ParseValue("secret")).Message);
        Assert.Equal("not an object path", Assert.Throws<FormatException>(() => Syntax.ParsePath("X.Name=\"secret")).Message);
    }

    [Fact]
    public async Task Help()
    {
        var outcome = await RunAsync(["--help"]);
        Assert.Equal(new Outcome(2, "", Arguments.Usage), outcome);
    }

    /// <summary>What fails before the tool connects.</summary>
    [Theory]
    [InlineData("https needs --ca <file> or --insecure", "class", "-t", "https")]
    [InlineData("https needs --ca <file> or --insecure", "identify", "-t", "https")]
    [InlineData("the value of --kdc is not a URL", "class", "--kdc", "token-of-a-gateway")]
    [InlineData("CA certificate of the KDC proxy: ", "class", "--kdc", "https://kdc.invalid/KdcProxy", "--kdc-ca", "")]
    [InlineData("CA certificate: ", "class", "-t", "https", "--ca", "")]
    public async Task Refusals(string error, string command, params string[] options)
    {
        var file = Path.GetTempFileName();
        try
        {
            string[] args = [command, "host.invalid", .. options.Select(option => option.Length == 0 ? file : option)];
            var outcome = await RunAsync([.. args, "-u", "u", "-p", "a secret"]);
            outcome.Failed($"ironwmi: {error}");
            Assert.DoesNotContain("secret", outcome.Error, StringComparison.Ordinal);
            Assert.DoesNotContain("token", outcome.Error, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Theory]
    [InlineData("server", "server", null)]
    [InlineData("server:80", "server", 80)]
    [InlineData("server:x", "server:x", null)]
    [InlineData("::1", "::1", null)]
    [InlineData("[::1]", "::1", null)]
    [InlineData("[::1]:80", "::1", 80)]
    public void Hosts(string text, string host, int? port) => Assert.Equal((host, port), Connections.SplitHost(text));

    [Fact]
    public void DcomPort()
    {
        static WmiClientOptions Options(string host) =>
            Connections.Dcom(Parse("class", host, "-u", "u", "-p", "p"), TextWriter.Null);
        Assert.Equal(("server", 135), (Options("server").ServerName, Options("server").ResolverPort));
        Assert.Equal(("server", 1350), (Options("server:1350").ServerName, Options("server:1350").ResolverPort));
        Assert.Throws<ToolException>(() => Options("server:x"));
    }
}
