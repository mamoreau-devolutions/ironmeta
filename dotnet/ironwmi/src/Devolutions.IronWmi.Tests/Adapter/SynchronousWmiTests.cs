using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Adapter;

public class SynchronousWmiTests
{
    [Fact]
    public async Task CallsBlock()
    {
        await using var host = new DcomHost();
        Exception? failure = null;

        // A thread that must run what is posted to it, as that of a window, and does not while it waits.
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new Deaf());
            failure = Record.Exception(() => Use(host.Client));
        });
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromMinutes(1)), "a call never returned");
        Assert.Null(failure);
    }

    private static void Use(WmiClientOptions options)
    {
        using var wmi = new SynchronousWmi(options);
        var processes = wmi.Query("SELECT * FROM Win32_Process").ToList();
        Assert.NotEmpty(processes);
        Assert.Equal(processes[0]["Name"], wmi.Query("SELECT Name FROM Win32_Process").First()["Name"]);

        var path = $"Win32_Process.Handle=\"{processes[0]["Handle"]}\"";
        Assert.Equal(0u, wmi.Invoke(path, "GetOwner")!["ReturnValue"]);
        var instance = wmi.Get(path);
        instance.Set("Name", new CimValue.String("renamed.exe"));
        wmi.Put(instance);
        Assert.Equal(new CimValue.String("renamed.exe"), wmi.Get(path).Get("Name"));
        wmi.Delete(path);
        Assert.Equal(WbemStatus.NotFound, Assert.Throws<WmiException>(() => wmi.Get(path)).Status);
        Assert.Throws<WmiException>(() => wmi.Query("SELECT").ToList());
    }

    private sealed class Deaf : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state)
        {
        }
    }
}
