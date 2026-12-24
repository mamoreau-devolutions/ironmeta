using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Net;
using System.Security;
using System.Text;
using Xunit;

namespace Devolutions.IronPosh.Automation.Tests;

using RunspacePool = System.Management.Automation.Runspaces.RunspacePool;

/// <summary>What applications do with a pool, against a real PowerShell.</summary>
internal static class Session
{
    private static readonly TimeSpan s_limit = TimeSpan.FromMinutes(3);

    public static async Task<PSDataCollection<PSObject>> InvokeAsync(
        RunspacePool pool, string script, params (string Name, object? Value)[] arguments)
    {
        using var shell = PowerShell.Create();
        shell.RunspacePool = pool;
        shell.AddScript(script);
        foreach (var (name, value) in arguments)
        {
            shell.AddParameter(name, value);
        }

        PSDataCollection<PSObject> output;
        try
        {
            output = await shell.InvokeAsync().WaitAsync(s_limit);
        }
        catch (RemoteException e)
        {
            throw new DescribedException(e, pool);
        }

        Assert.Empty(shell.Streams.Error);
        return output;
    }

    /// <summary>The failure of a pipeline, with all that the server told: its message alone may say nothing.</summary>
    /// <remarks>
    /// "An error occurred while creating the pipeline" is one: PowerShell puts it around any exception of .NET that it gets while
    /// it compiles a script. Windows PowerShell gave it once for the first pipelines of a new pool, and not in 260 other pools:
    /// the inner exception will tell why.
    /// </remarks>
    private sealed class DescribedException(RemoteException error, RunspacePool pool) : RemoteException(Describe(error, pool), error)
    {
        private static string Describe(RemoteException error, RunspacePool pool)
        {
            var state = pool.RunspacePoolStateInfo;
            var text = new StringBuilder(error.Message)
                .Append($"\npool: {state.State} {state.Reason}")
                .Append($"\nerror: {error.ErrorRecord?.FullyQualifiedErrorId}, {error.ErrorRecord?.CategoryInfo}")
                .Append($"\n{error.ErrorRecord?.ScriptStackTrace}");
            Append(error.SerializedRemoteException, "exception", 0);
            return text.ToString();

            void Append(PSObject? value, string name, int depth)
            {
                text.Append($"\n{new string(' ', depth * 2)}{name}: {value}");
                if (value is null || depth == 5)
                {
                    return;
                }

                foreach (var property in value.Properties.Where(p => p.Name is "StackTrace" or "HResult" or "ParamName" or "ObjectName"))
                {
                    text.Append($"\n{new string(' ', depth * 2)}  {property.Name}: {property.Value}");
                }

                if (value.Properties["InnerException"]?.Value is { } inner)
                {
                    Append(PSObject.AsPSObject(inner), "inner exception", depth + 1);
                }
            }
        }
    }

    /// <param name="info">A server that signs in.</param>
    public static async Task CheckAsync(RunspaceConnectionInfo info)
    {
        var host = new TestHost();
        using var pool = RunspaceFactory.CreateRunspacePool(1, 4, info, host);
        await Task.Factory.FromAsync(pool.BeginOpen, pool.EndOpen, null).WaitAsync(s_limit);

        // Requests at the same time, each with its own answer.
        var parallel = await Task.WhenAll(Enumerable.Range(0, 12).Select(i =>
            InvokeAsync(pool, "param($i) Start-Sleep -Milliseconds 100; $i; [runspace]::DefaultRunspace.InstanceId", ("i", i))));
        Assert.Equal(Enumerable.Range(0, 12), parallel.Select(r => (int)r[0].BaseObject));
        Assert.InRange(parallel.Select(r => r[1].BaseObject).Distinct().Count(), 2, 4);

        // Values both ways, the first larger than a fragment and than a request.
        var text = new string('x', 1_500_000);
        var secret = new NetworkCredential("", "s3cret").SecurePassword;
        var values = await InvokeAsync(
            pool,
            "param($text, $key, $credential, $none) $text; $key; $credential.GetNetworkCredential().Password; $null -eq $none",
            ("text", text), ("key", secret), ("credential", new PSCredential("user", secret)), ("none", null));
        Assert.Equal(text, values[0].BaseObject);
        Assert.Equal("s3cret", new NetworkCredential("", (SecureString)values[1].BaseObject).Password);
        Assert.Equal(["s3cret", true], values.Skip(2).Select(v => v.BaseObject));

        // A script of many fragments.
        var script = string.Concat(Enumerable.Range(0, 5000).Select(i => $"# line {i} of a long script\n")) + "'done'";
        Assert.Equal("done", (await InvokeAsync(pool, script))[0].BaseObject);

        // Objects, with what they have.
        var process = Assert.Single(await InvokeAsync(pool, "Get-Process -Id $PID"));
        Assert.Contains("Deserialized.System.Diagnostics.Process", process.TypeNames);
        Assert.InRange((int)process.Properties["Id"].Value, 1, int.MaxValue);

        using (var shell = PowerShell.Create())
        {
            shell.RunspacePool = pool;
            shell.AddScript("$input | Measure-Object -Sum; Write-Error bad; Write-Warning careful; Write-Information note; Write-Host shown; Read-Host");
            using var input = new PSDataCollection<int>(Enumerable.Range(1, 100));
            input.Complete();
            var output = await shell.InvokeAsync(input).WaitAsync(s_limit);
            Assert.Equal(5050.0, output[0].Properties["Sum"].Value);
            Assert.Equal("an answer", output[1].BaseObject);
            Assert.Equal(("bad", "careful"), (shell.Streams.Error[0].Exception.Message, shell.Streams.Warning[0].Message));
            Assert.Contains(shell.Streams.Information, i => i.MessageData.ToString() == "note");
            Assert.Contains("shown", string.Concat(host.Interface.Written));
        }

        var failed = await Assert.ThrowsAnyAsync<RemoteException>(() => InvokeAsync(pool, "throw 'no'"));
        Assert.Equal("no", failed.InnerException!.Message);

        // Stopped, and its runspace is free.
        using (var shell = PowerShell.Create())
        {
            shell.RunspacePool = pool;
            shell.AddScript("'started'; Start-Sleep 600");
            using var output = new PSDataCollection<PSObject>();
            var started = new TaskCompletionSource();
            output.DataAdded += (_, _) => started.TrySetResult();
            var running = shell.InvokeAsync<PSObject, PSObject>(null, output);
            await started.Task.WaitAsync(s_limit);
            await Task.Run(shell.Stop).WaitAsync(TimeSpan.FromSeconds(45));
            await Assert.ThrowsAnyAsync<RuntimeException>(() => running.WaitAsync(s_limit));
        }

        Assert.Equal(4, await Task.Run(pool.GetAvailableRunspaces).WaitAsync(s_limit));
        await Task.Run(pool.Close).WaitAsync(s_limit);
        Assert.Equal(RunspacePoolState.Closed, pool.RunspacePoolStateInfo.State);
    }
}
