using System.Collections;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Tests.Samples;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>What applications do with a Windows server, with the samples; the variables are those of
/// <see cref="WinRmLiveTests"/>.</summary>
// The KDC may be a proxy, which needs the HTTP client that some tests replace.
[Collection(NativeHttpTests.Name)]
public class ApplicationLiveTests
{
    private static WinRmOptions Connection(WinRmAuthentication authentication, int connections = 1)
    {
        var options = WinRmLiveTests.Connection(connections) with { Authentication = authentication };
        return authentication == WinRmAuthentication.Ntlm ? options : options with
        {
            KdcUrl = new Uri(WinRmLiveTests.Variable("IRONPOSH_TEST_KDC")),
            SecurityContextFactory = WinRmLiveTests.KdcAuthorities.OfVariable(),
        };
    }

    private static Task WithClientAsync(WinRmOptions connection, Func<SynchronousClient, Task> action) => Task.Run(async () =>
    {
        using var client = new SynchronousClient(() => new WinRmShellTransport(new() { Connection = connection }));
        client.LoginScript = c => c.SendCommand("$global:Greeting = 'hello'");
        client.OpenShell();
        await action(client);
    }).WaitAsync(TimeSpan.FromSeconds(120));

    /// <summary>The remote tools: they read objects by the names of their properties, and give values as parameters.</summary>
    [SkippableTheory]
    [InlineData(WinRmAuthentication.Ntlm)]
    [InlineData(WinRmAuthentication.Negotiate)]
    [InlineData(WinRmAuthentication.Kerberos)]
    public Task Tools_work(WinRmAuthentication authentication) => WithClientAsync(Connection(authentication), client =>
    {
        Assert.Equal("hello", client.SendCommand("$Greeting").Objects[0].AsString());

        var service = client.SendCommand("Get-Service", new Dictionary<string, object?> { ["Name"] = "WinRM" }).Objects[0];
        Assert.Equal(("WinRM", "Running"), (service["Name"]!.AsString(), service["Status"]!.ToString()));

        var wmi = client.SendWmi("SELECT Name, State, ProcessId FROM Win32_Service WHERE Name = 'WinRM'")[0];
        Assert.Equal("Running", wmi["State"]!.AsString());
        Assert.True((uint)wmi["ProcessId"]!.ToClrValue()! > 0);
        Assert.IsType<DateTime>(client.SendWmi("SELECT * FROM Win32_OperatingSystem")[0]["LastBootUpTime"]!.ToClrValue());
        Assert.NotEmpty(client.SendWmi("SELECT * FROM Win32_Share"));

        var processes = client.SendCommand("Get-Process", new Dictionary<string, object?> { ["Name"] = new[] { "lsass", "svchost" } }).Objects;
        Assert.Contains(processes, p => p["Name"]!.AsString() == "lsass" && p["Id"]!.AsInt32() > 0);

        var events = client.SendCommand(
            "param($Log, [int] $Count) Get-WinEvent -LogName $Log -MaxEvents $Count | select Id, LevelDisplayName, TimeCreated, Message",
            new Dictionary<string, object?> { ["Log"] = "System", ["Count"] = 20 }).Objects;
        Assert.Equal(20, events.Count);
        Assert.All(events, e => Assert.IsType<DateTime>(e["TimeCreated"]!.ToClrValue()));

        // A key of the registry, with a value of each kind, that is gone in the end. Bytes come from CIM.
        var key = $"IronPoshTest-{Guid.NewGuid():N}";
        var registry = client.SendCommand(
            """
            param([string] $Name, [byte[]] $Bytes, [string[]] $Lines, [long] $Number, [string] $Text)
            $path = "HKCU:\Software\$Name"
            $null = New-Item $path
            try {
                New-ItemProperty $path Bytes -Value $Bytes -PropertyType Binary | Out-Null
                New-ItemProperty $path Lines -Value $Lines -PropertyType MultiString | Out-Null
                New-ItemProperty $path Number -Value $Number -PropertyType QWord | Out-Null
                New-ItemProperty $path Text -Value $Text -PropertyType String | Out-Null
                Get-ItemProperty $path
                Invoke-CimMethod -Namespace root\default -ClassName StdRegProv -MethodName GetBinaryValue -Arguments @{
                    hDefKey = [uint32] 2147483649; sSubKeyName = "Software\$Name"; sValueName = "Bytes" }
            } finally { Remove-Item $path }
            """,
            new Dictionary<string, object?>
            {
                ["Name"] = key,
                ["Bytes"] = new byte[] { 0, 1, 255 },
                ["Lines"] = new[] { "one", "", "3" },
                ["Number"] = long.MaxValue,
                ["Text"] = "a 'text' with $signs",
            });
        Assert.Null(registry.Error);
        var values = registry.Objects[0];
        Assert.Equal(["0", "1", "255"], Items(values["Bytes"]!));
        Assert.Equal(["one", "", "3"], Items(values["Lines"]!));
        Assert.Equal((long.MaxValue, "a 'text' with $signs"), (values["Number"]!.AsInt64(), values["Text"]!.AsString()));
        Assert.Equal(["0", "1", "255"], Items(registry.Objects[1]["uValue"]!));
        return Task.CompletedTask;

        static IEnumerable<string> Items(PsValue value) => value.ToClrValue() is byte[] bytes
            ? bytes.Select(b => $"{b}")
            : ((PsCollection)value).Select(v => v.ToString()!);
    });

    /// <summary>A console: everything that a script may ask of the user.</summary>
    [SkippableFact]
    public Task Prompts_are_answered() => WithClientAsync(Connection(WinRmAuthentication.Ntlm), client =>
    {
        var id = client.RunCommand(
            """
            function f([Parameter(Mandatory)] [string] $Name, [Parameter(Mandatory)] [securestring] $Key) {
                "$Name $([Net.NetworkCredential]::new('', $Key).Password)"
            }
            f
            $Host.UI.ReadLine()
            $c = Get-Credential -Message 'who' -UserName 'someone'
            "$($c.UserName) $($c.GetNetworkCredential().Password)"
            $Host.UI.PromptForChoice('caption', 'message', [Management.Automation.Host.ChoiceDescription[]] ('&Yes', '&No'), 0)
            """);
        var output = new CommandOutput();
        var asked = new List<PsHostMethod>();
        while (!output.Done)
        {
            client.Receive(id, output);
            if (output.HostCall is not { } call)
            {
                continue;
            }

            asked.Add(call.Method);
            switch (call.Method)
            {
                case PsHostMethod.Prompt:
                    client.SendPromptResponse(new Hashtable { ["Name"] = "n", ["Key"] = new NetworkCredential("", "k").SecurePassword });
                    break;
                case PsHostMethod.PromptForChoice:
                    client.SendHostCallResponse(1);
                    break;
                case PsHostMethod.ReadLine:
                    client.SendHostCallResponse("a line");
                    break;
                default:
                    client.SendHostCallResponse(PsCredential.From(new NetworkCredential("someone", "p\u00e4ss")).ToValue());
                    break;
            }
        }

        client.TerminateCommand(id);
        Assert.Null(output.Error);
        Assert.Equal(["n k", "a line", "someone p\u00e4ss", "1"], output.Objects.Select(o => o.ToString()));
        Assert.Contains(PsHostMethod.PromptForChoice, asked);
        return Task.CompletedTask;
    });

    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Virtual_machines_are_managed(bool isSynchronous)
    {
        if (isSynchronous)
        {
            await WithClientAsync(Connection(WinRmAuthentication.Ntlm), client =>
                HyperVClientTests.ExerciseAsync(HyperVClient.Over(client), script =>
                {
                    Assert.Null(client.SendCommand(script).Error);
                    return Task.CompletedTask;
                }));
            return;
        }

        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(new() { Connection = Connection(WinRmAuthentication.Ntlm, 5) }));
        await HyperVClientTests.ExerciseAsync(HyperVClient.Over(pool), async script => (await pool.InvokeAsync(script)).EnsureNoErrors());
    }

    /// <summary>The certificate of a server is known by its hash, and no authority is asked.</summary>
    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Pinned_certificate_decides(bool isRight)
    {
        var seen = new ConcurrentBag<string>();
        await using (var first = await OpenAsync(hash => true))
        {
            Assert.Equal(2, (await first.InvokeAsync("1 + 1")).Output[0].AsInt32());
        }

        var pin = isRight ? Assert.Single(seen.Distinct()) : new string('0', 64);
        if (isRight)
        {
            await using var pool = await OpenAsync(hash => hash == pin);
            Assert.Equal(2, (await pool.InvokeAsync("1 + 1")).Output[0].AsInt32());
        }
        else
        {
            await Assert.ThrowsAsync<AuthenticationException>(() => OpenAsync(hash => hash == pin));
        }

        Task<RunspacePool> OpenAsync(Func<string, bool> decide) => RunspacePool.OpenAsync(new WinRmShellTransport(new()
        {
            Connection = WinRmLiveTests.Connection(server: "IRONPOSH_TEST_HTTPS_SERVER") with
            {
                UseTls = true,
                TlsOptions = new()
                {
                    CertificateValidationCallback = (_, certificate, _, _) =>
                    {
                        var hash = certificate!.GetCertHashString(HashAlgorithmName.SHA256);
                        seen.Add(hash);
                        return decide(hash);
                    },
                },
            },
        }));
    }

    /// <summary>A gateway gives one WebSocket for each connection, and the client may only have so many.</summary>
    [SkippableTheory]
    [InlineData(1, WinRmAuthentication.Ntlm)]
    [InlineData(4, WinRmAuthentication.Kerberos)]
    public async Task Gateway_forwards_the_session(int connections, WinRmAuthentication authentication)
    {
        var connection = Connection(authentication, connections);
        await using var tunnel = new Tunnel { MaxTokens = connections };
        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(new() { Connection = connection with { Connector = tunnel.Connector } }), new() { MaxRunspaces = 2 });
        var results = await Task.WhenAll(Enumerable.Range(0, 4).Select(i => pool.InvokeAsync($"'x' * 300000; {i}")));
        Assert.Equal([0, 1, 2, 3], results.Select(r => r.EnsureNoErrors().Output[1].AsInt32()));
        Assert.All(results, r => Assert.Equal(300_000, r.Output[0].AsString()!.Length));
        await pool.CloseAsync();
        Assert.InRange(tunnel.Tokens.Used, 1, connections);
    }
}
