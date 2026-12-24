using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Dcom;
using Devolutions.IronWmi.Tests.Interop;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.Wmio;
using Xunit;
using static Devolutions.IronWmi.Tests.Cli.Commands;

namespace Devolutions.IronWmi.Tests.Cli;

/// <summary>
/// The same commands print the same with the C# tool and with the Rust one. <c>IRONWMI_TEST_RUST_CLI</c> and
/// <c>IRONWMI_TEST_RUST_SERVER</c> name the Rust programs; without them, these tests are skipped.
/// </summary>
public sealed class InteropTests : IDisposable
{
    private readonly DirectoryInfo _files = Directory.CreateTempSubdirectory("ironwmi");

    public void Dispose() => _files.Delete(true);

    [SkippableTheory]
    [InlineData("dcom", "ntlm")]
    [InlineData("dcom", "negotiate")]
    [InlineData("winrm", "ntlm")]
    [InlineData("winrm", "negotiate")]
    [InlineData("https", "ntlm")]
    [InlineData("https", "negotiate")]
    [InlineData("credssp", "negotiate")]
    public async Task RustServerProgram(string transport, string authentication)
    {
        var program = RustTool();
        var transcripts = await Task.WhenAll(RecordAsync(null), RecordAsync(program));

        // Not only failures.
        Assert.StartsWith("$ query SELECT * FROM Win32_OperatingSystem\nWin32_OperatingSystem", transcripts[0], StringComparison.Ordinal);
        Assert.Contains("ironwmi test OS", transcripts[0], StringComparison.Ordinal);
        Assert.Equal(transcripts[1], transcripts[0]);

        async Task<string> RecordAsync(string? tool)
        {
            using var server = await RustServer.StartAsync();
            var port = transport switch
            {
                "dcom" => server.DcomPort,
                "https" => server.HttpsPort,
                _ => server.WinRmPort,
            };
            return await new Transcript(
                tool,
                $"127.0.0.1:{port}",
                Options(transport, authentication, null),
                RustServer.Password).RecordAsync();
        }
    }

    [SkippableTheory]
    [InlineData(false, "ntlm")]
    [InlineData(false, "negotiate")]
    [InlineData(true, "ntlm")]
    [InlineData(true, "negotiate")]
    public async Task CSharpServer(bool isTls, string authentication)
    {
        var program = RustTool();
        using var certificates = new Certificates();
        var transcripts = await Task.WhenAll(RecordAsync(null), RecordAsync(program));
        Assert.Contains("ironwmi test OS", transcripts[0], StringComparison.Ordinal);
        Assert.Equal(transcripts[1], transcripts[0]);

        async Task<string> RecordAsync(string? tool)
        {
            var options = TestServer.Options();
            await using var server = new TestServer(
                new WmiService(TestRepository.Create()),
                new()
                {
                    Accounts = options.Accounts,
                    SecurityContextFactory = options.SecurityContextFactory,
                    Certificate = isTls ? certificates.IssueServer("127.0.0.1") : null,
                    RequireChannelBinding = isTls,
                });
            return await new Transcript(
                tool,
                $"127.0.0.1:{server.Port}",
                Options(isTls ? "https" : "winrm", authentication, certificates.Authority.RawData),
                TestServer.Password).RecordAsync();
        }
    }

    [SkippableFact]
    public async Task IdentifyWithoutCredentials()
    {
        var program = RustTool();
        using var server = await RustServer.StartAsync();
        string[] http = ["identify", $"127.0.0.1:{server.WinRmPort}"];
        string[] https = ["identify", $"127.0.0.1:{server.HttpsPort}", "-t", "https", "--insecure"];
        foreach (var args in new[] { http, https, [.. http, .. Ntlm], [.. https, .. Ntlm] })
        {
            var expected = await RunProgramAsync(program, args, RustServer.Password);
            Assert.NotEmpty(expected.Succeeded());
            Assert.Equal(expected, await RunAsync(args));
        }
    }

    /// <summary>The Rust tool prints the events that came with the last one too.</summary>
    [SkippableTheory]
    [InlineData("dcom")]
    [InlineData("winrm")]
    public async Task Watch(string transport)
    {
        const string Block = "Test_Event\n  Name = one\n  Value = NULL\n";
        var program = RustTool();
        using var rust = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(new WmiClientOptions
        {
            ServerName = "127.0.0.1",
            ResolverPort = rust.DcomPort,
            Authentication = SecurityPackage.Ntlm,
            Credential = RustServer.Account,
        });
        await client.PutClassAsync(WmiClientInteropTests.NewClass("Test_Event", "__ExtrinsicEvent"));
        var instance = (await client.GetClassAsync("Test_Event")).SpawnInstance();
        instance.Set("Name", new CimValue.String("one"));
        await using var sink = await client.OpenObjectSinkAsync();

        var repository = TestRepository.Create();
        await using var server = new TestServer(new WmiService(repository));
        await using var raising = new CommandTests.Raising(repository);
        var isDcom = transport == "dcom";
        string[] args =
        [
            "watch", $"127.0.0.1:{(isDcom ? rust.DcomPort : server.Port)}",
            isDcom ? "SELECT * FROM Test_Event" : "SELECT * FROM __InstanceDeletionEvent WITHIN 1", "--count", "2", "-t",
            transport, .. Ntlm,
        ];
        var block = isDcom
            ? Block
            : "__InstanceDeletionEvent\n  TargetInstance = <instance of Win32_Process>\n";
        var watching = Task.WhenAll(RunAsync(args), RunProgramAsync(program, args, RustServer.Password));
        while (!watching.IsCompleted)
        {
            await sink.IndicateAsync([instance]);
            await Task.WhenAny(watching, Task.Delay(200));
        }

        var outcomes = await watching;
        Assert.Equal(block + block, Normalize(outcomes[0].Succeeded()));
        var expected = Normalize(outcomes[1].Succeeded());
        Assert.StartsWith(block + block, expected, StringComparison.Ordinal);
        Assert.Empty(expected.Replace(block, "", StringComparison.Ordinal));

        // The path of an event without a key has the name of the class only, whoever gives it.
        static string Normalize(string output) =>
            output.Replace("Test_Event.Name=\"one\"\n", "Test_Event\n", StringComparison.Ordinal);
    }

    /// <summary>
    /// Both tools against Windows, with the variables of the live tests of the clients. The names of the lab stay out of the
    /// messages.
    /// </summary>
    [SkippableTheory]
    [InlineData("dcom", "IRONWMI_TEST_SERVER", "ntlm")]
    [InlineData("dcom", "IRONWMI_TEST_SERVER", "negotiate")]
    [InlineData("winrm", "IRONWMI_WINRM_SERVER", "ntlm")]
    [InlineData("winrm", "IRONWMI_WINRM_SERVER", "negotiate")]
    [InlineData("https", "IRONWMI_WINRM_HTTPS_SERVER", "negotiate")]
    public async Task Windows(string transport, string server, string authentication)
    {
        var program = RustTool();
        var host = Variable(server);
        string[] options =
        [
            "-t", transport, "--auth", authentication, "-u", Variable("IRONWMI_TEST_USER"),
            .. transport == "https" ? ["--insecure"] : Array.Empty<string>(),
        ];
        var password = Variable("IRONWMI_TEST_PASSWORD");
        var transcripts = await Task.WhenAll(new[] { null, program }.Select(
            tool => new Transcript(tool, host, options, password).ReadAsync()));
        var lines = transcripts.Select(t => t.Split('\n')).ToArray();
        Assert.True(lines[0].Count(l => l == "exit code 0") >= 11, "too many commands failed");
        for (var (i, command) = (0, ""); i < Math.Min(lines[0].Length, lines[1].Length); i++)
        {
            command = lines[0][i].StartsWith("$ ", StringComparison.Ordinal) ? lines[0][i] : command;
            Assert.True(lines[0][i] == lines[1][i], $"the output differs at line {i + 1}, in {command}");
        }

        Assert.True(lines[0].Length == lines[1].Length, "one of the outputs is longer");
    }

    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    /// <summary>
    /// How to reach a test server. Its authority goes to a file; without one, any certificate will do: the Rust tool does
    /// not take the certificate of an authority, as that of the Rust server is, for that of a server.
    /// </summary>
    private string[] Options(string transport, string authentication, byte[]? authority)
    {
        string[] options = ["-t", transport, "--auth", authentication, "-u", @"TEST\alice"];
        if (transport == "credssp")
        {
            // The server has no Kerberos.
            return [.. options, "--allow-ntlm-delegation"];
        }

        if (transport != "https")
        {
            return options;
        }

        if (authority is null)
        {
            return [.. options, "--insecure"];
        }

        var path = Path.Combine(_files.FullName, Path.GetRandomFileName());
        File.WriteAllBytes(path, authority);
        return [.. options, "--ca", path];
    }
}
