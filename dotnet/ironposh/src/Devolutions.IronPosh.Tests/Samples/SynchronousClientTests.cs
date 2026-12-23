using System.Collections;
using System.ComponentModel;
using System.Net;
using System.Security;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Samples;

/// <summary>The sample client with a real PowerShell, on each kind of connection that applications use.</summary>
[Collection(RealPowerShell.Collection)]
public class SynchronousClientTests
{
    /// <summary>The standard streams of a process.</summary>
    private const string Local = "local pwsh";

    /// <summary>WinRM, with a server of ours in front of <c>pwsh</c>.</summary>
    private const string WinRm = "WinRM pwsh";

    /// <summary>A stream that something else opened, such as an SSH library.</summary>
    private const string Tunnel = "tunnel pwsh";

    private static async Task WithClientAsync(string kind, Action<SynchronousClient> action)
    {
        static IPsrpTransport Start()
        {
            try
            {
                return LocalPowerShell.Start(new() { Executables = [LocalPowerShellOptions.PowerShell] });
            }
            catch (Exception e) when (e is Win32Exception or IOException)
            {
                Skip.If(true, "there is no pwsh");
                throw;
            }
        }

        await Start().DisposeAsync();
        await using var server = new TestShellServer(Start);
        Func<IPsrpTransport> connect = kind switch
        {
            Local => Start,
            WinRm => () => new WinRmShellTransport(server.Options(1)),
            _ => () =>
            {
                var (near, far) = DuplexStream.Pair();
                _ = Task.Run(async () =>
                {
                    await using var shell = Start();
                    await using (far)
                    {
                        await OutOfProcessServer.RunAsync(far, shell);
                    }
                });
                return new OutOfProcessTransport(near);
            }
            ,
        };
        await Task.Run(() =>
        {
            using var client = new SynchronousClient(connect);
            action(client);
        }).WaitAsync(RealPowerShell.Limit);
    }

    [SkippableTheory]
    [InlineData(Local)]
    [InlineData(WinRm)]
    [InlineData(Tunnel)]
    public Task Does_what_applications_need(string kind) => WithClientAsync(kind, client =>
    {
        client.LoginScript = c => c.SendCommand("$global:Greeting = 'hello'");
        client.OpenShell();
        Assert.Equal("hello", client.SendCommand("$Greeting").Objects[0].AsString());

        // Every type of argument. A text is never a part of the script.
        var arguments = new Dictionary<string, object?>
        {
            ["Text"] = "'; exit # \"$x\"\r\n_x000A_ é",
            ["Secret"] = new NetworkCredential("", "s3cret").SecurePassword,
            ["Long"] = 1L << 40,
            ["Integer"] = -5,
            ["Flag"] = true,
            ["Single"] = 1.5f,
            ["Double"] = 0.1,
            ["Account"] = new NetworkCredential("user", "of account", "DOMAIN"),
            ["Nothing"] = null,
        };
        var echoed = client.SendCommand(
            """
            param($Text, [securestring] $Secret, $Long, $Integer, $Flag, $Single, $Double, [pscredential] $Account, $Nothing)
            $Text; [Net.NetworkCredential]::new('', $Secret).Password
            "$($Long.GetType().Name) $($Integer.GetType().Name) $($Flag.GetType().Name) $($Single.GetType().Name) $($Double.GetType().Name)"
            $Account.UserName; $Account.GetNetworkCredential().Password; $null -eq $Nothing
            """,
            arguments);
        Assert.Null(echoed.Error);
        Assert.Equal(
            [(string)arguments["Text"]!, "s3cret", "Int64 Int32 Boolean Single Double", "DOMAIN\\user", "of account", "True"],
            echoed.Objects.Select(o => o.ToString()));

        // All that is written, and what went wrong.
        var output = client.SendCommand(
            "Write-Warning w; Write-Verbose v -Verbose; $DebugPreference = 'Continue'; Write-Debug d; [pscustomobject]@{ A = 1 }");
        Assert.Equal(("w", "v", "d"), (output.Warning, output.Verbose, output.Debug));
        Assert.Equal(1, output.Objects[0]["A"]!.AsInt32());
        var missing = client.SendCommand("Get-Item /there/is/none").Error!;
        Assert.Equal(PsErrorCategory.ObjectNotFound, missing.Category);
        Assert.StartsWith("PathNotFound", missing.FullyQualifiedErrorId);
        Assert.Equal("stop", client.SendCommand("throw 'stop'").Error!.Message);

        // A script that asks.
        var prompt = Assert.Throws<UnexpectedPromptException>(() => client.SendCommand("Read-Host", nonInteractive: true));
        Assert.Equal(PsHostMethod.ReadLine, prompt.Call.Method);
        var id = client.RunCommand("function f([Parameter(Mandatory)][string] $Name, [Parameter(Mandatory)][securestring] $Key)" +
            "{ $Name; [Net.NetworkCredential]::new('', $Key).Password }; f");
        output = new CommandOutput();
        while (!output.Done)
        {
            client.Receive(id, output);
            if (output.HostCall?.Method == PsHostMethod.Prompt)
            {
                client.SendPromptResponse(new Hashtable { ["Name"] = "n", ["Key"] = new NetworkCredential("", "k").SecurePassword });
            }
        }

        client.TerminateCommand(id);
        Assert.Equal(["n", "k"], output.Objects.Select(o => o.AsString()));

        // One that never ends.
        id = client.RunCommand("'started'; Start-Sleep 1000");
        client.Receive(id, new CommandOutput());
        client.TerminateCommand(id);
        Assert.Equal("hello", client.SendCommand("$Greeting").Objects[0].AsString());

        // A new shell knows nothing of the one before.
        client.SendCommand("$global:Left = 1");
        client.CloseShell();
        client.OpenShell();
        Assert.Equal(["True"], client.SendCommand("$null -eq $Left").Objects.Select(o => o.ToString()));
    });
}
